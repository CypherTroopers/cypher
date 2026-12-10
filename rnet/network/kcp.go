package network

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"

	//	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cypherium/cypher/log"
	"github.com/cypherium/cypher/metrics"
	kcp "github.com/xtaci/kcp-go"
)

// ----------------------------------------------------------------------------------------------------
const (
	def_headerSize    = 6
	def_MaxPacketSize = 10 * 1024 * 1024
)

var (
	def_headerMagic = []byte{0xCC, 0xFF, 0xDD}

	kcpHybridSessions   = metrics.NewRegisteredGauge("rnet/kcp/sessions/hybrid", nil)
	kcpLegacySessions   = metrics.NewRegisteredGauge("rnet/kcp/sessions/legacy", nil)
	kcpHybridHandshakes = metrics.NewRegisteredCounter("rnet/kcp/handshake/hybrid", nil)
	kcpPQAuthHandshakes = metrics.NewRegisteredCounter("rnet/kcp/handshake/mldsa", nil)
	kcpLegacyHandshakes = metrics.NewRegisteredCounter("rnet/kcp/handshake/legacy", nil)
	kcpFailedHandshakes = metrics.NewRegisteredCounter("rnet/kcp/handshake/failed", nil)
	kcpRequiredRejected = metrics.NewRegisteredCounter("rnet/kcp/handshake/pq_required", nil)
	kcpLegacyFallbacks  = metrics.NewRegisteredCounter("rnet/kcp/handshake/fallback", nil)
	kcpListenerBusy     = metrics.NewRegisteredCounter("rnet/kcp/handshake/listener_busy", nil)
	kcpIdentityRejected = metrics.NewRegisteredCounter("rnet/kcp/pq/identity_rejected", nil)
	kcpRecordsRejected  = metrics.NewRegisteredCounter("rnet/kcp/pq/records_rejected", nil)
)

//----------------------------------------------------------------------------------------------------

// a connection will return an io.EOF after ReadTimeout if nothing has been
// sent.
var ReadTimeout = 3 * time.Minute // 60 * time.Second

// Global lock for 'ReadTimeout'
// Using a 'RWMutex' to be as efficient as possible, because it will be used
// quite a lot in 'Receive()'.
var readTimeoutLock = sync.RWMutex{}

// NewKCPAddress returns a new Address that has type PlainKCP with the given
// address addr.
func NewKCPAddress(addr string) Address {
	return NewAddress(PlainKCP, addr)
}

// NewKCPRouter returns a new Router using KCPHost as the underlying Host.
func NewKCPRouter(sid *ServerIdentity) (*Router, error) {
	return NewKCPRouterWithListenAddr(sid, "")
}

// NewKCPRouterWithListenAddr returns a new Router using KCPHost with the
// given listen address as the underlying Host.
func NewKCPRouterWithListenAddr(sid *ServerIdentity, listenAddr string) (*Router, error) {
	h, err := NewKCPHostWithListenAddr(sid, listenAddr)
	if err != nil {
		return nil, err
	}
	r := NewRouter(sid, h)
	return r, nil
}

// SetPQIdentity binds the committee signer to this KCP router.
// Call it before starting the router or dialing peers.
func (r *Router) SetPQIdentity(identity PQIdentity) {
	if host, ok := r.host.(*KCPHost); ok {
		host.pq.identity = identity
	}
}

// SetPQAuthActivation supplies the chain-head rule for mandatory v2. Call it
// before starting the router or dialing peers. The rule must be concurrency-safe.
func (r *Router) SetPQAuthActivation(active func() bool) {
	if host, ok := r.host.(*KCPHost); ok {
		host.pq.requirePQAuth = active
	}
}

// SetPQReachabilityMessage permits this one message type on an anonymous v2
// session. Call it before the router starts.
func (r *Router) SetPQReachabilityMessage(msgType MessageTypeID) {
	r.pqReachabilityMessage = msgType
}

// PQAuthEnabled reports whether this router requires v2.
func (r *Router) PQAuthEnabled() bool {
	host, ok := r.host.(*KCPHost)
	return ok && host.pq.effective().authenticate
}

// KCPConn implements the Conn interface using KCP with optional PQ encryption.
type KCPConn struct {
	conn         net.Conn
	closed       bool
	closedMut    sync.Mutex
	pq           *pqSession
	identity     PQIdentity
	firstHead    *[def_headerSize]byte // legacy header read while selecting the protocol
	activeGauge  metrics.Gauge         // guarded by closedMut
	probePending atomic.Bool

	receiveMutex sync.Mutex
	sendMutex    sync.Mutex
	counterSafe
}

// NewKCPConn opens a KCP connection using the configured encryption policy.
func NewKCPConn(addr Address) (*KCPConn, error) {
	return newKCPConn(addr, defaultPQOptions())
}

func newKCPConn(addr Address, opts pqOptions) (c *KCPConn, err error) {
	opts = opts.effective()
	defer func() { recordKCPHandshake(c, err) }()
	conn, err := dialKCP(addr)
	if err != nil {
		return nil, err
	}
	c = &KCPConn{conn: conn, identity: opts.identity}
	if !opts.enabled {
		return c, nil
	}
	c.pq, err = clientPQHandshake(conn, opts, addr.NetworkAddress())
	if err == nil {
		log.Debug("rnet PQ session established", "remote", c.Remote(), "outbound", true, "signed", len(c.pq.peerKey) != 0)
		return c, nil
	}
	c.Close()
	if opts.required || !errors.Is(err, errPQNoReply) {
		return nil, fmt.Errorf("rnet PQ dial: %w", err)
	}
	kcpLegacyFallbacks.Inc(1)
	log.Debug("rnet PQ probe timed out, retrying legacy", "remote", addr)
	legacy, err := dialKCP(addr)
	if err != nil {
		return nil, err
	}
	return &KCPConn{conn: legacy}, nil
}

func recordKCPHandshake(c *KCPConn, err error) {
	switch {
	case err != nil:
		kcpFailedHandshakes.Inc(1)
		if errors.Is(err, errPQRequired) {
			kcpRequiredRejected.Inc(1)
		}
		if errors.Is(err, errPQIdentity) {
			kcpIdentityRejected.Inc(1)
		}
	case c.pq != nil:
		kcpHybridHandshakes.Inc(1)
		if c.pq.auth != nil && c.pq.auth.mutual() {
			kcpPQAuthHandshakes.Inc(1)
		}
	default:
		kcpLegacyHandshakes.Inc(1)
	}
}

func dialKCP(addr Address) (*kcp.UDPSession, error) {
	netAddr := addr.NetworkAddress()
	var err error
	for i := 1; i <= MaxRetryConnect; i++ {
		var c *kcp.UDPSession
		c, err = kcp.DialWithOptions(netAddr, nil, 10, 3)
		if err == nil {
			return c, nil
		}
		if i < MaxRetryConnect {
			time.Sleep(WaitRetry)
		}
	}
	if err == nil {
		err = ErrTimeout
	}
	return nil, err
}

// Receive get the bytes from the connection then decodes the buffer.
// It returns the Envelope containing the message,
// or EmptyEnvelope and an error if something wrong happened.
func (c *KCPConn) Receive() (env *Envelope, e error) {
	buff, err := c.receiveRaw()
	if err != nil {
		if errors.Is(err, errPQRecord) {
			kcpRecordsRejected.Inc(1)
		}
		return nil, err
	}

	id, body, err := Unmarshal(buff)
	return &Envelope{
		MsgType: id,
		Msg:     body,
	}, err
}

// receiveRaw reads the size of the message, then the
// whole message. It returns the raw message as slice of bytes.
// If there is no message available, it blocks until one becomes
// available.
// In case of an error it returns a nil slice and the error.
func (c *KCPConn) setReadDeadline(d time.Duration) {
	readTimeoutLock.RLock()
	if d > 0 {
		c.conn.SetReadDeadline(time.Now().Add(d))
	} else {
		c.conn.SetReadDeadline(time.Time{})
	}
	readTimeoutLock.RUnlock()
}

func (c *KCPConn) receiveRaw() ([]byte, error) {
	c.receiveMutex.Lock()
	defer c.receiveMutex.Unlock()

	var headBuf [def_headerSize]byte
	if c.firstHead != nil {
		headBuf, c.firstHead = *c.firstHead, nil
	} else {
		c.setReadDeadline(ReadTimeout)
		_, err := io.ReadFull(c.conn, headBuf[:])
		c.setReadDeadline(0)
		if err != nil {
			if c.pq != nil {
				c.Close()
			}
			return nil, err
		}
	}

	total := readInt24(headBuf[:])
	if !bytes.Equal(headBuf[3:], def_headerMagic) || total > c.maxRecordSize() {
		if c.pq != nil {
			c.Close()
			return nil, errPQRecord
		}
		return nil, fmt.Errorf("invalid rnet frame header from %v (length %d)", c.Remote(), total)
	}
	if c.pq != nil && total < pqTagSize {
		c.Close()
		return nil, errPQRecord
	}
	b := make([]byte, total)
	c.setReadDeadline(ReadTimeout)
	n, err := io.ReadFull(c.conn, b)
	c.setReadDeadline(0)
	c.updateRx(def_headerSize + uint64(n))
	if err != nil {
		if c.pq != nil {
			c.Close()
		}
		return nil, handleError(err)
	}
	if c.pq != nil {
		b, err = c.pq.receive.open(headBuf, b)
		if err != nil {
			c.Close()
		}
	}
	return b, err
}

func (c *KCPConn) maxRecordSize() uint32 {
	if c.pq != nil && c.pq.auth != nil && !c.pq.auth.mutual() {
		return pqProbeMaxRecord
	}
	return def_MaxPacketSize
}

// Send converts the NetworkMessage into an ApplicationMessage
// and sends it using send().
// It returns the number of bytes sent and an error if anything was wrong.
func (c *KCPConn) Send(msg Message) (uint64, error) {
	c.sendMutex.Lock()
	defer c.sendMutex.Unlock()

	b, err := Marshal(msg)
	if err != nil {
		return 0, fmt.Errorf("Error marshaling  message: %s", err.Error())
	}
	return c.sendRaw(b)
}

// sendRaw writes one frame. The caller must hold sendMutex.
func (c *KCPConn) sendRaw(b []byte) (uint64, error) {
	size := len(b)
	if c.pq != nil {
		size += pqTagSize
	}
	if maxSize := c.maxRecordSize(); uint64(size) > uint64(maxSize) {
		return 0, fmt.Errorf("rnet packet size %d exceeds %d", size, maxSize)
	}
	headBuf := pqHeader(def_headerMagic, uint32(size))
	if c.pq != nil {
		var err error
		b, err = c.pq.send.seal(headBuf, b)
		if err != nil {
			c.Close()
			return 0, err
		}
	}
	sent, err := writeKCPBytes(c.conn, headBuf[:])
	if err == nil {
		var bodySent int
		bodySent, err = writeKCPBytes(c.conn, b)
		sent += bodySent
	}
	c.updateTx(uint64(sent))
	if err != nil {
		if c.pq != nil {
			c.Close()
		}
		return uint64(sent), handleError(err)
	}
	return uint64(sent), nil
}

// Remote returns the name of the peer at the end point of
// the connection.
func (c *KCPConn) Remote() Address {
	return Address(c.conn.RemoteAddr().String())
}

// Local returns the local address and port.
func (c *KCPConn) Local() Address {
	return NewKCPAddress(c.conn.LocalAddr().String())
}

// Type returns PlainKCP.
func (c *KCPConn) Type() ConnType {
	return PlainKCP
}

// IsClosed  return connection closing
func (c *KCPConn) IsClosed() bool {
	c.closedMut.Lock()
	defer c.closedMut.Unlock()
	return c.closed
}

// Close the connection.
// Returns error if it couldn't close the connection.
// trackSession counts open KCP connections that have reached the router.
func (c *KCPConn) trackSession() {
	if !metrics.Enabled {
		return
	}
	c.closedMut.Lock()
	defer c.closedMut.Unlock()
	if c.closed || c.activeGauge != nil {
		return
	}
	c.activeGauge = kcpLegacySessions
	if c.pq != nil {
		c.activeGauge = kcpHybridSessions
	}
	c.activeGauge.Inc(1)
}

func (c *KCPConn) Close() error {
	c.closedMut.Lock()
	defer c.closedMut.Unlock()
	if c.closed == true {
		return ErrClosed
	}
	err := c.conn.Close()
	c.closed = true
	if c.activeGauge != nil {
		c.activeGauge.Dec(1)
	}
	if err != nil {
		handleError(err)
	}
	return nil
}

// handleError translates the network-layer error to a set of errors
// used in our packages.
func handleError(err error) error {
	if strings.Contains(err.Error(), "use of closed") || strings.Contains(err.Error(), "broken pipe") {
		return ErrClosed
	} else if strings.Contains(err.Error(), "canceled") {
		return ErrCanceled
	} else if err == io.EOF || strings.Contains(err.Error(), "EOF") {
		return ErrEOF
	}

	if isKCPTimeout(err) {
		return ErrTimeout
	}
	return ErrUnknown
}

func isKCPTimeout(err error) bool {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	// The pinned kcp-go version reports its deadline with an unexported
	// "timeout" error that does not implement net.Error.
	return err.Error() == "timeout"
}

// KCPListener implements the Host-interface using Kcp as a communication
// channel.
type KCPListener struct {
	// the underlying golang/net listener.
	listener *kcp.Listener //net.Listener
	// the close channel used to indicate to the listener we want to quit.
	quit chan bool
	// quitListener is a channel to indicate to the closing function that the
	// listener has actually really quit.
	quitListener  chan bool
	listeningLock sync.Mutex
	listening     bool

	// closed tells the listen routine to return immediately if a
	// Stop() has been called.
	closed bool

	// actual listening addr which might differ from initial address in
	// case of ":0"-address.
	addr net.Addr

	// Is this a KCP or a TLS listener?
	conntype ConnType
	pq       pqOptions
	pending  chan struct{}
}

// NewKCPListener returns a KCPListener. This function binds globally using
// the port of 'addr'.
// It returns the listener and an error if one occurred during
// the binding.
// A subsequent call to Address() gives the actual listening
// address which is different if you gave it a ":0"-address.
func NewKCPListener(addr Address) (*KCPListener, error) {
	return NewKCPListenerWithListenAddr(addr, "")
}

// NewKCPListenerWithListenAddr returns a KCPListener. This function binds to the
// given 'listenAddr'. If it is empty, the function binds globally using
// the port of 'addr'.
// It returns the listener and an error if one occurred during
// the binding.
// A subsequent call to Address() gives the actual listening
// address which is different if you gave it a ":0"-address.
func NewKCPListenerWithListenAddr(addr Address, listenAddr string) (*KCPListener, error) {
	if addr.ConnType() != PlainKCP && addr.ConnType() != TLS {
		return nil, errors.New("KCPListener can only listen on KCP and TLS addresses")
	}
	t := &KCPListener{
		conntype:     addr.ConnType(),
		quit:         make(chan bool),
		quitListener: make(chan bool),
		pq:           defaultPQOptions(),
		pending:      make(chan struct{}, pqMaxPending),
	}
	listenOn, err := getListenAddress(addr, listenAddr)
	if err != nil {
		return nil, err
	}
	ln, err := kcp.ListenWithOptions(listenOn, nil, 10, 3) //Listen(listenOn)
	if err != nil {
		return nil, errors.New("Error opening listener: " + err.Error())
	}
	t.listener = ln
	t.addr = t.listener.Addr()
	return t, nil
}

// Listen accepts KCP sessions, with protocol selection performed before delivery.
func (t *KCPListener) Listen(fn func(Conn)) error {
	t.listeningLock.Lock()
	if t.closed {
		t.listeningLock.Unlock()
		return nil
	}
	if t.listening {
		t.listeningLock.Unlock()
		return errors.New("rnet listener already started")
	}
	t.listening = true
	t.listeningLock.Unlock()
	defer close(t.quitListener)

	for {
		conn, err := t.listener.AcceptKCP()
		if err != nil {
			select {
			case <-t.quit:
				return nil
			default:
				return err
			}
		}
		c := &KCPConn{conn: conn, identity: t.pq.identity}
		if !t.pq.effective().enabled {
			recordKCPHandshake(c, nil)
			go fn(c)
			continue
		}
		select {
		case t.pending <- struct{}{}:
			go t.acceptPQ(c, fn)
		default:
			kcpListenerBusy.Inc(1)
			c.Close()
		}
	}
}

func (t *KCPListener) acceptPQ(c *KCPConn, fn func(Conn)) {
	err := t.negotiatePQ(c)
	recordKCPHandshake(c, err)
	<-t.pending
	if err != nil {
		c.Close()
		log.Debug("rnet handshake rejected", "remote", c.Remote(), "err", err)
		return
	}
	select {
	case <-t.quit:
		c.Close()
	default:
		fn(c)
	}
}

func (t *KCPListener) negotiatePQ(c *KCPConn) error {
	opts := t.pq.effective()
	c.conn.SetDeadline(time.Now().Add(pqHandshakeTimeout))
	defer c.conn.SetDeadline(time.Time{})
	var header [def_headerSize]byte
	if _, err := io.ReadFull(c.conn, header[:]); err != nil {
		return err
	}
	switch {
	case bytes.Equal(header[3:], pqMagic):
		var err error
		c.pq, err = serverPQHandshake(c.conn, header, opts)
		if err != nil {
			return err
		}
		log.Debug("rnet PQ session established", "remote", c.Remote(), "outbound", false, "signed", len(c.pq.peerKey) != 0)
	case bytes.Equal(header[3:], def_headerMagic):
		if opts.required || opts.authenticate {
			return errPQRequired
		}
		c.firstHead = &header
	default:
		return errPQHandshake
	}
	return nil
}

// Stop closes the listener and waits for the accept loop.
func (t *KCPListener) Stop() error {
	t.listeningLock.Lock()
	defer t.listeningLock.Unlock()
	if t.closed {
		return ErrClosed
	}
	t.closed = true
	close(t.quit)
	err := t.listener.Close()
	if t.listening {
		<-t.quitListener
		t.listening = false
	}
	return err
}

// Address returns the listening address.
func (t *KCPListener) Address() Address {
	t.listeningLock.Lock()
	defer t.listeningLock.Unlock()
	return NewAddress(t.conntype, t.addr.String())
}

// Listening returns whether it's already listening.
func (t *KCPListener) Listening() bool {
	t.listeningLock.Lock()
	defer t.listeningLock.Unlock()
	return t.listening
}

// getListenAddress returns the address the listener should listen
// on given the server's address (addr) and the address it was told to listen
// on (listenAddr), which could be empty.
// Rules:
// 1. If there is no listenAddr, bind globally with addr.
// 2. If there is only an IP in listenAddr, take the port from addr.
// 3. If there is an IP:Port in listenAddr, take only listenAddr.
// Otherwise return an error.
func getListenAddress(addr Address, listenAddr string) (string, error) {
	// If no `listenAddr`, bind globally.
	if listenAddr == "" {
		return GlobalBind(addr.NetworkAddress())
	}
	_, port, err := net.SplitHostPort(addr.NetworkAddress())
	if err != nil {
		return "", err
	}

	// If 'listenAddr' only contains the host, combine it with the port
	// of 'addr'.
	splitted := strings.Split(listenAddr, ":")
	if len(splitted) == 1 && port != "" {
		return splitted[0] + ":" + port, nil
	}

	// If host and port in `listenAddr`, choose this one.
	hostListen, portListen, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return "", err
	}
	if hostListen != "" && portListen != "" {
		return listenAddr, nil
	}

	return "", fmt.Errorf("Invalid combination of 'addr' (%s) and 'listenAddr' (%s)", addr.NetworkAddress(), listenAddr)
}

// KCPHost implements the Host interface using KCP connections.
type KCPHost struct {
	sid *ServerIdentity
	*KCPListener
}

// NewKCPHost returns a new Host using KCP connection based type.
func NewKCPHost(sid *ServerIdentity) (*KCPHost, error) {
	return NewKCPHostWithListenAddr(sid, "")
}

// NewKCPHostWithListenAddr returns a new Host using KCP connection based type
// listening on the given address.
func NewKCPHostWithListenAddr(sid *ServerIdentity, listenAddr string) (*KCPHost, error) {
	h := &KCPHost{sid: sid}
	var err error
	h.KCPListener, err = NewKCPListenerWithListenAddr(sid.Address, listenAddr)
	return h, err
}

// Connect can only connect to PlainKCP connections.
// It will return an error if it is not a PlainKCP-connection-type.
func (t *KCPHost) Connect(si *ServerIdentity) (Conn, error) {
	switch si.Address.ConnType() {
	case PlainKCP:
		c, err := newKCPConn(si.Address, t.pq)
		return c, err
	case InvalidConnType:
		return nil, errors.New("This address is not correctly formatted: " + si.Address.String())
	}
	return nil, fmt.Errorf("KCPHost %s can't handle this type of connection: %s", si.Address, si.Address.ConnType())
}

func readInt24(b []byte) uint32 {
	return uint32(b[2]) | uint32(b[1])<<8 | uint32(b[0])<<16
}

func putInt24(v uint32, b []byte) {
	b[0] = byte(v >> 16)
	b[1] = byte(v >> 8)
	b[2] = byte(v)
}
