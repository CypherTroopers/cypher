package p2p

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/p2p/enode"
)

func waitPQCondition(t *testing.T, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if ready() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("transport condition did not become true")
}

func startTransitionServer(t *testing.T, cfg Config) *Server {
	t.Helper()
	cfg.MaxPeers = 8
	cfg.NoDial = true
	cfg.NoDiscovery = true
	cfg.ListenAddr = "127.0.0.1:0"
	srv := &Server{Config: cfg}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Stop)
	return srv
}

func connectTransitionPeer(srv *Server, endpoint *enode.Node) error {
	fd, err := net.DialTimeout("tcp", nodeAddr(endpoint).String(), time.Second)
	if err != nil {
		return err
	}
	return srv.SetupConn(fd, staticDialedConn, endpoint)
}

func TestPQScheduledTransportCoexistence(t *testing.T) {
	var required atomic.Bool
	mixedConfig := testPQTransportConfig(t, common.Hash{1})
	mixedConfig.AllowLegacy = true
	mixed := startTransitionServer(t, Config{
		PrivateKey: newkey(), PQTransport: mixedConfig, PQTransportRequired: required.Load,
	})
	legacy := startTransitionServer(t, Config{PrivateKey: newkey()})
	pq := startTransitionServer(t, Config{PQTransport: testPQTransportConfig(t, common.Hash{1})})
	legacyEndpoint, pqEndpoint := mixed.Self(), mixed.PQSelf()
	if legacyEndpoint.IsPQEndpoint() || pqEndpoint == nil || !pqEndpoint.IsPQEndpoint() || legacyEndpoint.TCP() != pqEndpoint.TCP() {
		t.Fatal("scheduled capability did not retain both identities on the same endpoint")
	}
	if err := connectTransitionPeer(legacy, legacyEndpoint); err != nil {
		t.Fatalf("legacy peer rejected before P3: %v", err)
	}
	if err := connectTransitionPeer(pq, pqEndpoint); err != nil {
		t.Fatalf("prepared PQ connection failed: %v", err)
	}
	waitPQCondition(t, func() bool { return mixed.PeerCount() == 2 })

	required.Store(true)
	mixed.RefreshTransportPolicy()
	waitPQCondition(t, func() bool { return mixed.PeerCount() == 1 && legacy.PeerCount() == 0 })
	if !mixed.Self().IsPQEndpoint() || mixed.Peers()[0].ID() != pq.Self().ID() {
		t.Fatal("P3 failed to preserve the authenticated PQ peer")
	}
	if err := connectTransitionPeer(legacy, legacyEndpoint); err == nil {
		t.Fatal("legacy peer admitted after P3")
	}

	// A permitted canonical rollback restores the same admission policy that
	// a node restarted at that earlier height would have.
	required.Store(false)
	mixed.RefreshTransportPolicy()
	if mixed.Self().IsPQEndpoint() {
		t.Fatal("legacy identity was not restored after rollback")
	}
	if err := connectTransitionPeer(legacy, legacyEndpoint); err != nil {
		t.Fatalf("legacy admission was not restored after rollback: %v", err)
	}
	waitPQCondition(t, func() bool { return mixed.PeerCount() == 2 })
}

type policyTestTransport struct {
	transport
	read  func() (Msg, error)
	write func(Msg) error
}

func (t *policyTestTransport) ReadMsg() (Msg, error)  { return t.read() }
func (t *policyTestTransport) WriteMsg(msg Msg) error { return t.write(msg) }

func TestPQSessionPolicyChecksEveryMessage(t *testing.T) {
	var required atomic.Bool
	srv := &Server{Config: Config{PQTransportRequired: required.Load}}
	writes := 0
	c := &conn{transport: &policyTestTransport{
		read: func() (Msg, error) {
			required.Store(true) // the head advances while a read is blocked
			return Msg{Code: 0x10}, nil
		},
		write: func(Msg) error { writes++; return nil },
	}}
	c.policyCheck = func() error { return srv.transportPolicyError(c) }
	if err := c.WriteMsg(Msg{}); err != nil || writes != 1 {
		t.Fatal("legacy write rejected before the boundary")
	}
	if _, err := c.ReadMsg(); !errors.Is(err, errPQIdentityRequired) {
		t.Fatalf("read crossed the boundary without revalidation: %v", err)
	}
	if err := c.WriteMsg(Msg{}); !errors.Is(err, errPQIdentityRequired) || writes != 1 {
		t.Fatalf("legacy write allowed after the boundary: %v", err)
	}
	c.pqIdentity = true
	if err := c.WriteMsg(Msg{}); err != nil || writes != 2 {
		t.Fatalf("PQ session rejected: %v", err)
	}
}

func TestPQTransportDemultiplexing(t *testing.T) {
	for _, tc := range []struct {
		name   string
		prefix []byte
		pq     bool
	}{
		{"TLS ClientHello", []byte{0x16, 0x03, 0x01}, true},
		{"TLS record version", []byte{0x16, 0x03, 0x03}, true},
		{"legacy ECIES", []byte{0x04, 0x03, 0x01}, false},
		{"EIP-8 length resembling TLS", []byte{0x16, 0x03, 0x04}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			srv := &Server{Config: Config{PQTransport: &PQTransportConfig{AllowLegacy: true}}, pqTLS: &tls.Config{}}
			c := &conn{fd: a, transport: newRLPX(a, false)}
			written := make(chan error, 1)
			go func() { _, err := b.Write(tc.prefix); written <- err }()
			pq, err := srv.selectPQTransport(c, nil)
			if err != nil || pq != tc.pq {
				t.Fatalf("protocol selection = %t, %v", pq, err)
			}
			var got [3]byte
			if _, err := io.ReadFull(c.fd, got[:]); err != nil || string(got[:]) != string(tc.prefix) {
				t.Fatal("protocol sniffing consumed handshake bytes")
			}
			if err := <-written; err != nil {
				t.Fatal(err)
			}
		})
	}
}

type transitionNAT struct{ ip net.IP }

func (n transitionNAT) String() string                                           { return "test-auto-nat" }
func (n transitionNAT) ExternalIP() (net.IP, error)                              { return n.ip, nil }
func (n transitionNAT) AddMapping(string, int, int, string, time.Duration) error { return nil }
func (n transitionNAT) DeleteMapping(string, int, int) error                     { return nil }

func TestPQAutomaticNATUpdatesBothEndpoints(t *testing.T) {
	pqConfig := testPQTransportConfig(t, common.Hash{1})
	pqConfig.AllowLegacy = true
	ip := net.IPv4(203, 0, 113, 23)
	srv := startTransitionServer(t, Config{PrivateKey: newkey(), PQTransport: pqConfig, NAT: transitionNAT{ip}})
	waitPQCondition(t, func() bool { return srv.Self().IP().Equal(ip) && srv.PQSelf().IP().Equal(ip) })
	if srv.Self().TCP() == 0 || srv.Self().TCP() != srv.PQSelf().TCP() {
		t.Fatal("NAT update lost or changed the listening port")
	}
}

func TestPQDiscoveryBindsLegacyIdentity(t *testing.T) {
	legacyKey := newkey()
	pqConfig := testPQTransportConfig(t, common.Hash{1})
	pqConfig.AllowLegacy = true
	srv := startTransitionServer(t, Config{PrivateKey: legacyKey, PQTransport: pqConfig})
	d := newPQPeerDiscovery(srv)
	peer := &Peer{rw: &conn{node: enode.NewV4(&legacyKey.PublicKey, net.IPv4(127, 0, 0, 1), 30303, 0)}}
	now := time.Now()
	packet, err := d.packet(peer, now)
	if err != nil || len(packet.Records) != 1 {
		t.Fatalf("could not prepare bound endpoint: %v", err)
	}
	id, err := d.directID(peer, packet, now)
	if err != nil || id != srv.PQSelf().ID() {
		t.Fatalf("valid binding rejected: %v", err)
	}
	for _, mutate := range []func(*pqDiscoveryPacket){
		func(p *pqDiscoveryPacket) { p.LegacyBinding = nil },
		func(p *pqDiscoveryPacket) { p.Records[0].Port++ },
		func(p *pqDiscoveryPacket) {
			digest := p.Records[0].legacyBindingDigest(pqConfig.Domain)
			p.LegacyBinding, _ = crypto.Sign(digest[:], newkey())
		},
	} {
		bad := pqDiscoveryPacket{Records: append([]pqEndpointRecord(nil), packet.Records...), LegacyBinding: append([]byte(nil), packet.LegacyBinding...)}
		mutate(&bad)
		if _, err := d.directID(peer, bad, now); err == nil {
			t.Fatal("unbound or changed endpoint accepted as the legacy peer")
		}
	}
	peer.rw.pqIdentity = true
	if _, err := d.directID(peer, packet, now); err == nil {
		t.Fatal("ECDSA binding accepted on a PQ-only session")
	}
}

func TestPQLegacyDiscoveryRetirementAndRollback(t *testing.T) {
	var allowed atomic.Bool
	a, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	gate := &policyUDPConn{UDPConn: a, allowed: allowed.Load}
	var payload [32]byte
	// Retired traffic is discarded in both directions without closing the
	// sockets. No legacy packet reaches the discovery signature verifier.
	a.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := b.WriteToUDP([]byte("retired"), a.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := gate.ReadFromUDP(payload[:]); err == nil {
		t.Fatal("retired legacy UDP packet was delivered")
	}
	b.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := gate.WriteToUDP([]byte("retired"), b.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.ReadFromUDP(payload[:]); err == nil {
		t.Fatal("retired legacy UDP packet was sent")
	}
	allowed.Store(true)
	a.SetReadDeadline(time.Now().Add(time.Second))
	b.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := b.WriteToUDP([]byte("restored"), a.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	if n, _, err := gate.ReadFromUDP(payload[:]); err != nil || string(payload[:n]) != "restored" {
		t.Fatalf("legacy receive did not resume after rollback: %v", err)
	}
	if _, err := gate.WriteToUDP([]byte("restored"), b.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	if n, _, err := b.ReadFromUDP(payload[:]); err != nil || string(payload[:n]) != "restored" {
		t.Fatalf("legacy send did not resume after rollback: %v", err)
	}
}

func TestPQDiscoveryRetriesAuthenticatedEndpoints(t *testing.T) {
	srv := startTransitionServer(t, Config{PQTransport: testPQTransportConfig(t, common.Hash{1})})
	d := newPQPeerDiscovery(srv)
	now := time.Now()
	id := enode.ID{1}
	d.direct[id] = pqEndpointRecord{IP: net.IPv4(127, 0, 0, 1), Port: 30303, Expires: uint64(now.Add(-time.Minute).Unix())}
	d.known = []*enode.Node{enode.NewPQEndpoint(id, net.IPv4(127, 0, 0, 1), 30303)}
	if node := d.retryEndpoint(); node == nil || node.ID() != id || !node.IsPQEndpoint() {
		t.Fatal("authenticated endpoint was lost after its first dial attempt")
	}
	if _, err := d.records(now); err != nil {
		t.Fatal(err)
	}
	if len(d.direct) != 0 {
		t.Fatal("expired endorsement was retained for gossip")
	}
	if d.retryEndpoint() == nil {
		t.Fatal("expiration of an endorsement erased the independently pinned dial hint")
	}
}

func TestPQRestartUsesPinnedHintsAfterCutoff(t *testing.T) {
	var required atomic.Bool
	seedPQ := testPQTransportConfig(t, common.Hash{1})
	seedPQ.AllowLegacy = true
	seed := &Server{Config: Config{
		PrivateKey: newkey(), PQTransport: seedPQ, PQTransportRequired: required.Load,
		MaxPeers: 12, ListenAddr: "127.0.0.1:0",
	}}
	if err := seed.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(seed.Stop)
	legacySeed := seed.Self()
	clientPQ := testPQTransportConfig(t, common.Hash{1})
	clientPQ.AllowLegacy = true
	clientConfig := Config{
		PrivateKey: newkey(), PQTransport: clientPQ, PQTransportRequired: required.Load,
		MaxPeers: 12, ListenAddr: "127.0.0.1:0", NodeDatabase: filepath.Join(t.TempDir(), "nodes"),
		StaticNodes: []*enode.Node{legacySeed},
	}
	client := &Server{Config: clientConfig}
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Stop)
	waitPQCondition(t, func() bool {
		nodes, err := client.nodedb.PQEndpoints(clientPQ.Domain[:])
		return err == nil && len(nodes) == 1 && nodes[0].ID() == seed.PQSelf().ID()
	})
	client.Stop()
	waitPQCondition(t, func() bool { return seed.PeerCount() == 0 })
	required.Store(true)
	seed.RefreshTransportPolicy()
	// The only configured static endpoint still uses the old ECDSA identity.
	// Restart must recover the previously authenticated PQ hint from the DB.
	restarted := &Server{Config: clientConfig}
	if err := restarted.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Stop)
	waitPQCondition(t, func() bool {
		for _, peer := range restarted.Peers() {
			if peer.ID() == seed.PQSelf().ID() && peer.rw.pqIdentity {
				return true
			}
		}
		return false
	})
	for _, peer := range restarted.Peers() {
		if !peer.rw.pqIdentity {
			t.Fatal("restart admitted a legacy peer after the cutoff")
		}
	}
}

func TestPQDialHintEvictionIsBoundedAndDeterministic(t *testing.T) {
	d := newPQPeerDiscovery(&Server{})
	for i := 1; i <= enode.MaxCachedPQEndpoints+2; i++ {
		d.rememberEndpoint(enode.NewPQEndpoint(enode.ID{byte(i)}, net.IPv4(127, 0, 0, 1), 30303))
	}
	if len(d.known) != enode.MaxCachedPQEndpoints || d.known[0].ID() != (enode.ID{3}) {
		t.Fatal("hint cache did not evict the oldest inserted endpoints")
	}
	d.rememberEndpoint(enode.NewPQEndpoint(enode.ID{3}, net.IPv4(127, 0, 0, 1), 30303))
	if d.known[0].ID() != (enode.ID{3}) {
		t.Fatal("unchanged repeated advertisement changed eviction order")
	}
	d.rememberEndpoint(enode.NewPQEndpoint(enode.ID{3}, net.IPv4(127, 0, 0, 1), 30304))
	if len(d.known) != enode.MaxCachedPQEndpoints || d.known[0].ID() != (enode.ID{4}) ||
		d.known[len(d.known)-1].ID() != (enode.ID{3}) {
		t.Fatal("changed endpoint was not placed at the end of the bounded cache")
	}
}
