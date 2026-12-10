package p2p

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/cypherium/cypher/p2p/enode"
)

var errPQIdentityRequired = errors.New("devp2p requires an ML-DSA identity and X25519/ML-KEM TLS")

func (srv *Server) hasLegacyTransport() bool {
	return srv.PQTransport == nil || srv.PQTransport.AllowLegacy
}

func (srv *Server) pqTransportRequired() bool {
	return !srv.hasLegacyTransport() || (srv.PQTransportRequired != nil && srv.PQTransportRequired())
}

func (srv *Server) legacyDiscoveryAllowed() bool {
	return srv.hasLegacyTransport() && (srv.LegacyDiscoveryDisabled == nil || !srv.LegacyDiscoveryDisabled())
}

// SupportsEndpoint reports configured capability, not current admission policy.
// Static endpoints stay registered across a permitted head rollback.
func (srv *Server) SupportsEndpoint(n *enode.Node) bool {
	if n == nil {
		return false
	}
	if n.IsPQEndpoint() {
		return srv.PQTransport != nil
	}
	return srv.hasLegacyTransport()
}

func (srv *Server) isSelfID(id enode.ID) bool {
	return (srv.pqID != (enode.ID{}) && id == srv.pqID) ||
		(srv.legacyID != (enode.ID{}) && id == srv.legacyID)
}

func (srv *Server) checkDialEndpoint(n *enode.Node) error {
	if !srv.SupportsEndpoint(n) {
		return errors.New("unsupported peer identity")
	}
	if srv.isSelfID(n.ID()) {
		return errSelf
	}
	if !n.IsPQEndpoint() && srv.pqTransportRequired() {
		return errPQIdentityRequired
	}
	return nil
}

func (srv *Server) transportPolicyError(c *conn) error {
	if srv.pqTransportRequired() && !c.pqIdentity {
		return errPQIdentityRequired
	}
	return nil
}

// RefreshTransportPolicy removes sessions that were opened before a cutoff and
// rechecks static dial candidates after a head advance or rollback. Admission
// and message checks read the policy independently of this notification.
func (srv *Server) RefreshTransportPolicy() {
	srv.lock.Lock()
	running := srv.running
	srv.lock.Unlock()
	if !running {
		return
	}
	srv.doPeerOp(func(peers map[enode.ID]*Peer) {
		for _, peer := range peers {
			if srv.transportPolicyError(peer.rw) != nil {
				peer.Disconnect(DiscUselessPeer)
			}
		}
		srv.dialsched.recheckStatic()
	})
}

// selectPQTransport selects one authenticated protocol without downgrade retry.
// A TLS ClientHello starts with 16 03 01/03. A valid legacy ECIES packet starts
// with 04, or its EIP-8 length is followed by an uncompressed ECIES key (04).
// The first three bytes therefore distinguish the valid formats unambiguously.
func (srv *Server) selectPQTransport(c *conn, dialDest *enode.Node) (bool, error) {
	if dialDest != nil {
		if err := srv.checkDialEndpoint(dialDest); err != nil {
			return false, err
		}
		return dialDest.IsPQEndpoint(), nil
	}
	if srv.pqTLS == nil {
		if srv.pqTransportRequired() {
			return false, errPQIdentityRequired
		}
		return false, nil
	}
	if !srv.hasLegacyTransport() {
		return true, nil
	}
	con, ok := c.transport.(*rlpx)
	if !ok {
		return false, errors.New("mixed PQ transport requires RLPx framing")
	}
	var prefix [3]byte
	if _, err := io.ReadFull(c.fd, prefix[:]); err != nil {
		return false, err
	}
	buffered := &prefixedConn{Conn: c.fd, prefix: bytes.NewReader(prefix[:])}
	c.fd, con.fd = buffered, buffered
	pq := prefix[0] == 0x16 && prefix[1] == 0x03 && (prefix[2] == 0x01 || prefix[2] == 0x03)
	if !pq && srv.pqTransportRequired() {
		return false, errPQIdentityRequired
	}
	return pq, nil
}

type prefixedConn struct {
	net.Conn
	prefix *bytes.Reader
}

func (c *prefixedConn) Read(b []byte) (int, error) {
	if c.prefix.Len() != 0 {
		return c.prefix.Read(b)
	}
	return c.Conn.Read(b)
}

// policyUDPConn suppresses legacy discovery traffic after retirement without
// destroying the socket. A permitted head rollback can restore discovery with
// the same behavior as a restart at that height.
type policyUDPConn struct {
	*net.UDPConn
	allowed func() bool
}

func (c *policyUDPConn) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	for {
		n, addr, err := c.UDPConn.ReadFromUDP(b)
		if err != nil || c.allowed() {
			return n, addr, err
		}
	}
}

func (c *policyUDPConn) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	if !c.allowed() {
		return len(b), nil // a local policy drop behaves like a lost UDP packet
	}
	return c.UDPConn.WriteToUDP(b, addr)
}

// policyIterator pauses legacy discovery sources, including DNS lookups, while
// retired. It does not promote a legacy identity into a trusted PQ identity.
type policyIterator struct {
	enode.Iterator
	allowed func() bool
	done    chan struct{}
	once    sync.Once
}

func newPolicyIterator(it enode.Iterator, allowed func() bool) enode.Iterator {
	return &policyIterator{Iterator: it, allowed: allowed, done: make(chan struct{})}
}

func (it *policyIterator) Next() bool {
	for {
		for !it.allowed() {
			timer := time.NewTimer(100 * time.Millisecond)
			select {
			case <-timer.C:
			case <-it.done:
				timer.Stop()
				return false
			}
		}
		select {
		case <-it.done:
			return false
		default:
		}
		if !it.Iterator.Next() {
			return false
		}
		if it.allowed() {
			return true
		}
	}
}

func (it *policyIterator) Close() {
	it.once.Do(func() {
		close(it.done)
		it.Iterator.Close()
	})
}
