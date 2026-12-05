package p2p

import (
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
}

func newPQPeerDiscovery(server *Server) *pqPeerDiscovery {
	return &pqPeerDiscovery{
		server: server, queue: make(chan *enode.Node, pqDiscoveryCache), done: make(chan struct{}),
		direct: make(map[enode.ID]pqEndpointRecord), seen: make(map[enode.ID]uint64),
	}
}

func (d *pqPeerDiscovery) protocol() Protocol {
	return Protocol{Name: "pqdisc", Version: 1, Length: 1, Run: d.run}
}

func (d *pqPeerDiscovery) Next() bool {
	select {
	case <-d.done:
		return false
	case d.node = <-d.queue:
		return true
	}
}

func (d *pqPeerDiscovery) Node() *enode.Node { return d.node }
func (d *pqPeerDiscovery) Close()            { d.closeOnce.Do(func() { close(d.done) }) }

func (d *pqPeerDiscovery) records(now time.Time) ([]pqEndpointRecord, error) {
	self := d.server.pqSelf
	config := d.server.PQTransport
	d.mu.Lock()
	defer d.mu.Unlock()
	records := make([]pqEndpointRecord, 0, pqDiscoveryBatch)
	if self.TCP() != 0 {
		if d.own.Expires < uint64(now.Add(pqDiscoveryPeriod).Unix()) {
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

func (d *pqPeerDiscovery) learn(peer *Peer, records []pqEndpointRecord, now time.Time) {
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
		if err != nil || node.ID() == d.server.localID() {
			continue
		}
		if node.ID() == peer.ID() && !remote.IP.Equal(node.IP()) {
			continue
		}
		d.remember(node, record, node.ID() == peer.ID(), now)
	}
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
		records, err := d.records(now)
		if err != nil {
			return err
		}
		lastSend = now
		return Send(rw, 0, records)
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
			var records []pqEndpointRecord
			if err := packet.msg.Decode(&records); err != nil || len(records) > pqDiscoveryBatch {
				return errors.New("malformed PQ discovery packet")
			}
			lastReceive = now
			d.learn(peer, records, now)
		}
	}
}
