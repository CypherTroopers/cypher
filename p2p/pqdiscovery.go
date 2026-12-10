package p2p

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/p2p/enode"
	"github.com/cypherium/cypher/p2p/netutil"
	"github.com/cypherium/cypher/rlp"
)

const (
	pqEndpointContext = "CPH-PQ-PEER-ENDPOINT-v1"
	pqEndpointLife    = 10 * time.Minute
	pqDiscoveryPeriod = time.Minute
	pqDiscoveryBatch  = 16
	pqDiscoveryLimit  = 64 * 1024
	pqDiscoveryCache  = 128
)

type pqEndpointRecord struct {
	Public    []byte
	IP        []byte
	Port      uint16
	Expires   uint64
	Signature []byte
}

// Version 2 authenticates the transition from a legacy peer identity to its
// independently pinned PQ endpoint. It never transfers static/trusted status.
type pqDiscoveryPacket struct {
	Records       []pqEndpointRecord
	LegacyBinding []byte
}

func (r pqEndpointRecord) legacyBindingDigest(domain common.Hash) common.Hash {
	encoded, _ := rlp.EncodeToBytes([]interface{}{"CPH-PQ-PEER-BIND-v1", domain, r.Public, r.IP, r.Port, r.Expires, r.Signature})
	return crypto.Keccak256Hash(encoded)
}

func (r pqEndpointRecord) digest(domain common.Hash) common.Hash {
	// All fields have fixed RLP types and bounded sizes after decoding.
	encoded, _ := rlp.EncodeToBytes([]interface{}{domain, r.IP, r.Port, r.Expires})
	return crypto.Keccak256Hash(encoded)
}

func (r pqEndpointRecord) validate(domain common.Hash, now time.Time) (*enode.Node, error) {
	if (len(r.IP) != net.IPv4len && len(r.IP) != net.IPv6len) || r.Port == 0 ||
		r.Expires <= uint64(now.Unix()) || r.Expires > uint64(now.Add(2*pqEndpointLife).Unix()) ||
		len(r.Signature) != mldsa.MLDSA44SignatureSize {
		return nil, errors.New("invalid PQ endpoint record")
	}
	ip := net.IP(r.IP)
	if ip.IsUnspecified() || ip.IsMulticast() || (len(ip) == net.IPv6len && ip.To4() != nil) {
		return nil, errors.New("invalid PQ endpoint address")
	}
	public, err := mldsa.NewPublicKey(mldsa.MLDSA44(), r.Public)
	if err != nil {
		return nil, err
	}
	digest := r.digest(domain)
	if err := mldsa.Verify(public, digest[:], r.Signature, &mldsa.Options{Context: pqEndpointContext}); err != nil {
		return nil, errors.New("invalid PQ endpoint signature")
	}
	return enode.NewPQEndpoint(PQNodeID(public), ip, int(r.Port)), nil
}

// pqPeerDiscovery exchanges signed endpoint records over authenticated devp2p
// connections. A dial always checks the resulting node ID again in TLS.
type pqPeerDiscovery struct {
	server    *Server
	queue     chan *enode.Node
	done      chan struct{}
	closeOnce sync.Once
	node      *enode.Node
	mu        sync.Mutex
	own       pqEndpointRecord
	direct    map[enode.ID]pqEndpointRecord
	seen      map[enode.ID]uint64
	retry     uint64
	known     []*enode.Node // bounded, insertion-ordered dial hints; not endorsements
}

func newPQPeerDiscovery(server *Server) *pqPeerDiscovery {
	return &pqPeerDiscovery{
		server: server, queue: make(chan *enode.Node, pqDiscoveryCache), done: make(chan struct{}),
		direct: make(map[enode.ID]pqEndpointRecord), seen: make(map[enode.ID]uint64),
	}
}

func (d *pqPeerDiscovery) protocol() Protocol {
	return Protocol{Name: "pqdisc", Version: 2, Length: 1, Run: d.run}
}

func (d *pqPeerDiscovery) Next() bool {
	// Keep authenticated endpoints available after legacy connections close at
	// P3, even if an earlier dial was skipped because all peer slots were full.
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-d.done:
			return false
		case d.node = <-d.queue:
			return true
		case <-ticker.C:
			if node := d.retryEndpoint(); node != nil {
				d.node = node
				return true
			}
		}
	}
}

func (d *pqPeerDiscovery) retryEndpoint() *enode.Node {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.known) == 0 {
		return nil
	}
	node := d.known[d.retry%uint64(len(d.known))]
	d.retry++
	return node
}

func (d *pqPeerDiscovery) loadEndpoints() {
	if d.server.nodedb == nil {
		return
	}
	nodes, err := d.server.nodedb.PQEndpoints(d.server.PQTransport.Domain[:])
	if err != nil {
		d.server.log.Warn("Ignoring invalid PQ dial-hint cache", "err", err)
		return
	}
	for _, node := range nodes {
		if !d.server.isSelfID(node.ID()) &&
			(d.server.NetRestrict == nil || d.server.NetRestrict.Contains(node.IP())) {
			d.known = append(d.known, node)
		}
	}
}

// rememberEndpoint runs with d.mu held. It saves new or changed authenticated
// endpoints in insertion order, evicting the oldest deterministically. A fresh
// advertisement of an unchanged endpoint does not cause repeated disk writes.
func (d *pqPeerDiscovery) rememberEndpoint(node *enode.Node) {
	for i, previous := range d.known {
		if previous.ID() == node.ID() {
			if previous.IP().Equal(node.IP()) && previous.TCP() == node.TCP() {
				return
			}
			d.known = append(d.known[:i], d.known[i+1:]...)
			break
		}
	}
	if len(d.known) == enode.MaxCachedPQEndpoints {
		d.known = d.known[1:]
	}
	d.known = append(d.known, node)
	if d.server.nodedb != nil {
		if err := d.server.nodedb.StorePQEndpoints(d.server.PQTransport.Domain[:], d.known); err != nil {
			d.server.log.Warn("Could not store PQ dial hints", "err", err)
		}
	}
}

func (d *pqPeerDiscovery) Node() *enode.Node { return d.node }
func (d *pqPeerDiscovery) Close()            { d.closeOnce.Do(func() { close(d.done) }) }

func (d *pqPeerDiscovery) records(now time.Time) ([]pqEndpointRecord, error) {
	self := d.server.PQSelf()
	config := d.server.PQTransport
	d.mu.Lock()
	defer d.mu.Unlock()
	records := make([]pqEndpointRecord, 0, pqDiscoveryBatch)
	if self.TCP() != 0 {
		if d.own.Expires < uint64(now.Add(pqDiscoveryPeriod).Unix()) ||
			!net.IP(d.own.IP).Equal(self.IP()) || int(d.own.Port) != self.TCP() {
			ip := self.IP()
			if ipv4 := ip.To4(); ipv4 != nil {
				ip = ipv4
			}
			record := pqEndpointRecord{
				Public: config.Key.PublicKey().Bytes(), IP: ip,
				Port: uint16(self.TCP()), Expires: uint64(now.Add(pqEndpointLife).Unix()),
			}
			digest := record.digest(config.Domain)
			signature, err := config.Key.SignDeterministic(digest[:], &mldsa.Options{Context: pqEndpointContext})
			if err != nil {
				return nil, err
			}
			record.Signature = signature
			d.own = record
		}
		records = append(records, d.own)
	}
	for id, record := range d.direct {
		if record.Expires <= uint64(now.Unix()) {
			delete(d.direct, id)
		} else if len(records) < pqDiscoveryBatch {
			records = append(records, record)
		}
	}
	return records, nil
}

func (d *pqPeerDiscovery) learn(peer *Peer, records []pqEndpointRecord, directID enode.ID, now time.Time) {
	remote, ok := peer.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return
	}
	for _, record := range records {
		if netutil.CheckRelayIP(remote.IP, record.IP) != nil ||
			(d.server.NetRestrict != nil && !d.server.NetRestrict.Contains(record.IP)) {
			continue
		}
		node, err := record.validate(d.server.PQTransport.Domain, now)
		if err != nil || d.server.isSelfID(node.ID()) {
			continue
		}
		if node.ID() == directID && !remote.IP.Equal(node.IP()) {
			continue
		}
		d.remember(node, record, node.ID() == directID, now)
	}
}

func (d *pqPeerDiscovery) packet(peer *Peer, now time.Time) (pqDiscoveryPacket, error) {
	records, err := d.records(now)
	if err != nil {
		return pqDiscoveryPacket{}, err
	}
	packet := pqDiscoveryPacket{Records: records}
	if peer.rw.pqIdentity || len(records) == 0 {
		return packet, nil
	}
	// A legacy packet must start with the sender's own listening endpoint.
	if !bytes.Equal(records[0].Public, d.server.PQTransport.Key.PublicKey().Bytes()) {
		return pqDiscoveryPacket{}, nil
	}
	digest := records[0].legacyBindingDigest(d.server.PQTransport.Domain)
	packet.LegacyBinding, err = crypto.Sign(digest[:], d.server.PrivateKey)
	return packet, err
}

func (d *pqPeerDiscovery) directID(peer *Peer, packet pqDiscoveryPacket, now time.Time) (enode.ID, error) {
	if peer.rw.pqIdentity {
		if len(packet.LegacyBinding) != 0 {
			return enode.ID{}, errors.New("PQ discovery must not use a legacy binding on PQ transport")
		}
		return peer.ID(), nil
	}
	if len(packet.Records) == 0 {
		if len(packet.LegacyBinding) != 0 {
			return enode.ID{}, errors.New("legacy binding without a PQ endpoint")
		}
		return enode.ID{}, nil
	}
	sig := packet.LegacyBinding
	if len(sig) != crypto.SignatureLength || sig[64] > 1 {
		return enode.ID{}, errors.New("missing or invalid legacy PQ endpoint binding")
	}
	record := packet.Records[0]
	digest := record.legacyBindingDigest(d.server.PQTransport.Domain)
	public, err := crypto.SigToPub(digest[:], sig)
	if err != nil || enode.PubkeyToIDV4(public) != peer.ID() ||
		!crypto.VerifySignature(crypto.FromECDSAPub(public), digest[:], sig[:64]) {
		return enode.ID{}, errors.New("PQ endpoint is not bound to the authenticated legacy peer")
	}
	node, err := record.validate(d.server.PQTransport.Domain, now)
	if err != nil {
		return enode.ID{}, errors.New("invalid direct PQ endpoint")
	}
	return node.ID(), nil
}

func (d *pqPeerDiscovery) remember(node *enode.Node, record pqEndpointRecord, direct bool, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	id := node.ID()
	if direct {
		if previous, ok := d.direct[id]; (!ok && len(d.direct) < pqDiscoveryCache) ||
			(ok && previous.Expires <= record.Expires) {
			d.direct[id] = record
		}
		d.rememberEndpoint(node)
	}
	if d.seen[id] >= record.Expires {
		return
	}
	if len(d.seen) >= pqDiscoveryCache {
		for id, expires := range d.seen {
			if expires <= uint64(now.Unix()) {
				delete(d.seen, id)
			}
		}
		if len(d.seen) >= pqDiscoveryCache {
			return
		}
	}
	select {
	case d.queue <- node:
		d.seen[id] = record.Expires
	default:
	}
}

func (d *pqPeerDiscovery) run(peer *Peer, rw MsgReadWriter) error {
	lastSend, lastReceive := time.Time{}, time.Time{}
	sendRecords := func(now time.Time) error {
		packet, err := d.packet(peer, now)
		if err != nil {
			return err
		}
		lastSend = now
		return Send(rw, 0, packet)
	}
	done := make(chan struct{})
	defer close(done)
	type incoming struct {
		msg Msg
		err error
	}
	input := make(chan incoming)
	go func() {
		for {
			msg, err := rw.ReadMsg()
			select {
			case input <- incoming{msg: msg, err: err}:
			case <-done:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	if err := sendRecords(time.Now()); err != nil {
		return err
	}
	ticker := time.NewTicker(pqDiscoveryPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-d.done:
			return nil
		case <-ticker.C:
			if now := time.Now(); now.Sub(lastSend) >= pqDiscoveryPeriod/2 {
				if err := sendRecords(now); err != nil {
					return err
				}
			}
		case packet := <-input:
			if packet.err != nil {
				return packet.err
			}
			now := time.Now()
			if packet.msg.Code != 0 || packet.msg.Size > pqDiscoveryLimit {
				return errors.New("invalid PQ discovery message")
			}
			if now.Sub(lastReceive) < pqDiscoveryPeriod/2 {
				if err := packet.msg.Discard(); err != nil {
					return err
				}
				continue
			}
			var discovery pqDiscoveryPacket
			if err := packet.msg.Decode(&discovery); err != nil || len(discovery.Records) > pqDiscoveryBatch {
				return errors.New("malformed PQ discovery packet")
			}
			directID, err := d.directID(peer, discovery, now)
			if err != nil {
				return err
			}
			lastReceive = now
			d.learn(peer, discovery.Records, directID, now)
		}
	}
}
