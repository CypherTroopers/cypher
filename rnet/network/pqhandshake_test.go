package network

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cypherium/cypher/crypto/bls"
)

type pqTestIdentity struct {
	key     bls.SecretKey
	members []PQMember
	corrupt bool
}

var initTestBLS = sync.OnceValue(func() error { return bls.Init(bls.CurveFp254BNb) })

func testPQIdentity(t *testing.T) *pqTestIdentity {
	t.Helper()
	if err := initTestBLS(); err != nil {
		t.Fatal(err)
	}
	id := new(pqTestIdentity)
	id.key.SetByCSPRNG()
	return id
}

func (i *pqTestIdentity) LocalBLS() ([]byte, func([]byte) []byte) {
	return i.key.GetPublicKey().Serialize(), func(digest []byte) []byte {
		sig := i.key.SignHash(digest).Serialize()
		if i.corrupt {
			sig[0] ^= 1
		}
		return sig
	}
}

func (i *pqTestIdentity) CommitteeBLS() []PQMember {
	return i.members
}

func (i *pqTestIdentity) VerifyBLSDigest(public, digest, signature []byte) bool {
	var key bls.PublicKey
	var sig bls.Sign
	return key.Deserialize(public) == nil && sig.Deserialize(signature) == nil && sig.VerifyHash(&key, digest)
}

type pqTestMessage struct {
	Number uint64
	Text   string
}

var pqTestMessageType = RegisterMessage(pqTestMessage{})

func runPQTestPair(t *testing.T, clientID, serverID PQIdentity, target string) (*KCPConn, *KCPConn, error, error) {
	return runPQTestOptions(t, pqOptions{enabled: true, required: true, identity: clientID},
		pqOptions{enabled: true, required: true, identity: serverID}, target)
}

func runPQTestOptions(t *testing.T, clientOpts, serverOpts pqOptions, target string) (*KCPConn, *KCPConn, error, error) {
	t.Helper()
	a, b := net.Pipe()
	client := &KCPConn{conn: a, identity: clientOpts.identity}
	server := &KCPConn{conn: b, identity: serverOpts.identity}
	t.Cleanup(func() { client.Close(); server.Close() })
	listener := &KCPListener{pq: serverOpts}
	inbound := make(chan error, 1)
	go func() {
		err := listener.negotiatePQ(server)
		if err != nil {
			server.Close()
		}
		inbound <- err
	}()
	s, err := clientPQHandshake(a, clientOpts, target)
	if err != nil {
		client.Close()
	}
	client.pq = s
	return client, server, err, <-inbound
}

func TestPQHandshakeRoundTrip(t *testing.T) {
	clientID, serverID := testPQIdentity(t), testPQIdentity(t)
	clientKey, _ := clientID.LocalBLS()
	serverKey, _ := serverID.LocalBLS()
	clientAddr := "127.0.0.1:8000"
	serverAddr := "127.0.0.1:8001"
	members := []PQMember{{clientAddr, clientKey}, {serverAddr, serverKey}}
	clientID.members, serverID.members = members, members
	client, server, outbound, inbound := runPQTestPair(t, clientID, serverID, serverAddr)
	if outbound != nil || inbound != nil {
		t.Fatalf("handshake: client %v, server %v", outbound, inbound)
	}
	if !bytes.Equal(client.pq.peerKey, serverKey) || !bytes.Equal(server.pq.peerKey, clientKey) {
		t.Fatal("incorrect authenticated BLS keys")
	}

	// Verify the router accepts the authenticated identity over the encrypted stream.
	sent := make(chan error, 1)
	go func() { _, err := client.Send(NewServerIdentity(clientAddr)); sent <- err }()
	router := &Router{}
	gotIdentity, err := router.receiveServerIdentity(server)
	if err != nil || gotIdentity.Address.NetworkAddress() != clientAddr {
		t.Fatalf("router identity = %v, err %v", gotIdentity, err)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	exchangePQTestMessage(t, server, client, 1)
	exchangePQTestMessage(t, client, server, 2)
	if client.pq.send.counter != 3 || server.pq.receive.counter != 3 ||
		server.pq.send.counter != 2 || client.pq.receive.counter != 2 {
		t.Fatal("finish and application records must use distinct counters per direction")
	}
}

func exchangePQTestMessage(t *testing.T, from, to *KCPConn, number uint64) {
	t.Helper()
	to.conn.SetDeadline(time.Now().Add(2 * time.Second))
	from.conn.SetDeadline(time.Now().Add(2 * time.Second))
	want := &pqTestMessage{Number: number, Text: "HotStuff transport test"}
	// Receive manages the read deadline, so bound pipe I/O with a separate wait.
	sent := make(chan error, 1)
	go func() { _, err := from.Send(want); sent <- err }()
	received := make(chan error, 1)
	go func() {
		env, err := to.Receive()
		if err == nil && (env.MsgType != pqTestMessageType || *env.Msg.(*pqTestMessage) != *want) {
			err = errors.New("received an out-of-order or different message")
		}
		received <- err
	}()
	select {
	case err := <-received:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("encrypted frame did not arrive")
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
}

func TestPQHandshakeChecksServerIdentity(t *testing.T) {
	serverID := testPQIdentity(t)
	otherKey, _ := testPQIdentity(t).LocalBLS()
	addr := "127.0.0.1:8001"
	for _, tt := range []struct {
		name    string
		server  PQIdentity
		known   bool
		wantErr error
	}{
		{name: "unknown unsigned server"},
		{name: "known unsigned server", known: true, wantErr: errPQIdentity},
		{name: "wrong committee key", server: serverID, known: true, wantErr: errPQIdentity},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var clientID PQIdentity
			if tt.known {
				known := testPQIdentity(t)
				known.members = []PQMember{{addr, otherKey}}
				clientID = known
			}
			client, _, err, _ := runPQTestPair(t, clientID, tt.server, addr)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("got %v, want %v", err, tt.wantErr)
			}
			if tt.wantErr == nil && len(client.pq.peerKey) != 0 {
				t.Fatal("an unsigned peer was marked signed")
			}
		})
	}
}

func TestPQHandshakeRejectsInvalidSignature(t *testing.T) {
	clientID, serverID := testPQIdentity(t), testPQIdentity(t)
	serverID.corrupt = true
	_, _, clientErr, _ := runPQTestPair(t, clientID, serverID, "")
	if !errors.Is(clientErr, errPQIdentity) {
		t.Fatalf("invalid server signature: %v", clientErr)
	}
	serverID.corrupt, clientID.corrupt = false, true
	_, _, _, serverErr := runPQTestPair(t, clientID, serverID, "")
	if !errors.Is(serverErr, errPQIdentity) {
		t.Fatalf("invalid client signature: %v", serverErr)
	}
}

func TestPQRejectsUnboundRouterIdentity(t *testing.T) {
	clientID, serverID := testPQIdentity(t), testPQIdentity(t)
	clientKey, _ := clientID.LocalBLS()
	serverKey, _ := serverID.LocalBLS()
	addr := "127.0.0.1:8000"
	serverID.members = []PQMember{{addr, clientKey}, {"127.0.0.1:8001", serverKey}}
	client, server, outbound, inbound := runPQTestPair(t, clientID, serverID, "")
	if outbound != nil || inbound != nil {
		t.Fatalf("handshake: client %v, server %v", outbound, inbound)
	}
	fakeAddr := NewServerIdentity("127.0.0.1:8001")
	go client.Send(fakeAddr)
	router := &Router{}
	if _, err := router.receiveServerIdentity(server); !errors.Is(err, errPQIdentity) {
		t.Fatalf("wrong advertised address was accepted: %v", err)
	}
}

func TestPQFrameTamperAndNonceExhaustion(t *testing.T) {
	client, server, outbound, inbound := runPQTestPair(t, nil, nil, "")
	if outbound != nil || inbound != nil {
		t.Fatalf("handshake: client %v, server %v", outbound, inbound)
	}
	plain := []byte("frame")
	header := pqHeader(def_headerMagic, uint32(len(plain)+pqTagSize))
	body, err := client.pq.send.seal(header, plain)
	if err != nil {
		t.Fatal(err)
	}
	body[len(body)-1] ^= 1
	go writePQPacket(client.conn, header, body)
	if _, err := server.receiveRaw(); !errors.Is(err, errPQRecord) || !server.IsClosed() {
		t.Fatalf("tampered frame returned %v, closed=%t", err, server.IsClosed())
	}
	client.pq.send.counter = math.MaxUint64
	if _, err := client.pq.send.seal(header, plain); !errors.Is(err, errPQRecord) {
		t.Fatalf("exhausted frame counter returned %v", err)
	}
}

func TestKCPPQCompatibility(t *testing.T) {
	for _, tt := range []struct {
		name           string
		client, server pqOptions
		wantEncrypted  bool
	}{
		{name: "strict hybrid", client: pqOptions{enabled: true, required: true}, server: pqOptions{enabled: true, required: true}, wantEncrypted: true},
		{name: "legacy to new", server: pqOptions{enabled: true}},
		{name: "new to legacy", client: pqOptions{enabled: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			addr := NewKCPAddress("127.0.0.1:0")
			listener, err := NewKCPListenerWithListenAddr(addr, addr.NetworkAddress())
			if err != nil {
				t.Fatal(err)
			}
			listener.pq = tt.server
			defer listener.Stop()
			received := make(chan error, 2)
			go listener.Listen(func(conn Conn) {
				defer conn.Close()
				env, err := conn.Receive()
				if err != nil {
					return // the old listener discards the initial PQ probe
				}
				if env.MsgType != pqTestMessageType || env.Msg.(*pqTestMessage).Number != 42 ||
					(conn.(*KCPConn).pq != nil) != tt.wantEncrypted {
					err = errors.New("unexpected payload or encryption status")
				}
				received <- err
			})
			conn, err := newKCPConn(listener.Address(), tt.client)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if (conn.pq != nil) != tt.wantEncrypted {
				t.Fatal("wrong client connection mode")
			}
			if _, err := conn.Send(&pqTestMessage{Number: 42}); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-received:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("message did not arrive")
			}
		})
	}
}

func TestPQRequiredRejectsLegacyHeader(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	listener := &KCPListener{pq: pqOptions{enabled: true, required: true}}
	header := pqHeader(def_headerMagic, 10)
	go a.Write(header[:])
	if err := listener.negotiatePQ(&KCPConn{conn: b}); !errors.Is(err, errPQRequired) {
		t.Fatalf("strict listener rejected legacy with %v", err)
	}
}

func TestPQPartialResponseDoesNotPermitLegacy(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() {
		defer b.Close()
		if _, err := io.CopyN(io.Discard, b, def_headerSize+pqClientSize); err == nil {
			b.Write(pqMagic[:1])
		}
	}()
	if _, err := clientPQHandshake(a, pqOptions{enabled: true}, ""); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("partial handshake must be an error without fallback, got %v", err)
	}
}

func TestKCPPQSlowHandshakeDoesNotBlockAccept(t *testing.T) {
	addr := NewKCPAddress("127.0.0.1:0")
	listener, err := NewKCPListenerWithListenAddr(addr, addr.NetworkAddress())
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Stop()
	go listener.Listen(func(c Conn) { c.Close() })
	stalled, err := dialKCP(listener.Address())
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	if _, err := io.WriteString(stalled, "a"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for len(listener.pending) != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(listener.pending) != 1 {
		t.Fatal("partial handshake never reached listener")
	}
	start := time.Now()
	conn, err := newKCPConn(listener.Address(), pqOptions{enabled: true, required: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if time.Since(start) >= pqHandshakeTimeout || len(listener.pending) == 0 {
		t.Fatal("second handshake did not finish before the partial handshake expired")
	}
}

type pqAuthTestIdentity struct {
	*pqTestIdentity
	chain  [32]byte
	local  atomic.Pointer[mldsa.PrivateKey]
	roster atomic.Pointer[[]PQAuthMember]
	blsID  []byte
}

func testPQAuthIdentity(t *testing.T) *pqAuthTestIdentity {
	t.Helper()
	id := &pqAuthTestIdentity{pqTestIdentity: testPQIdentity(t), chain: [32]byte{1}}
	id.blsID, _ = id.LocalBLS()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	id.local.Store(key)
	return id
}

func (id *pqAuthTestIdentity) LocalMLDSA() ([]byte, []byte, *mldsa.PrivateKey) {
	key := id.local.Load()
	if key == nil {
		return id.blsID, nil, nil
	}
	return id.blsID, key.PublicKey().Bytes(), key
}

func (id *pqAuthTestIdentity) CommitteeMLDSA() []PQAuthMember {
	return *id.roster.Load()
}

func (id *pqAuthTestIdentity) RnetAuthDomain() [32]byte { return id.chain }

func (id *pqAuthTestIdentity) member(address string) PQAuthMember {
	return PQAuthMember{PQMember: PQMember{Address: address, PublicKey: id.blsID}, MLDSAKey: id.local.Load().PublicKey().Bytes()}
}

func authOptions(id PQIdentity) pqOptions {
	return pqOptions{enabled: true, required: true, authenticate: true, identity: id}
}

func TestRnetPQAuthActivationRejectsExistingLegacySessions(t *testing.T) {
	clientID, serverID := testPQAuthIdentity(t), testPQAuthIdentity(t)
	const clientAddr, serverAddr = "127.0.0.1:8000", "127.0.0.1:8001"
	members := []PQAuthMember{clientID.member(clientAddr), serverID.member(serverAddr)}
	clientID.roster.Store(&members)
	serverID.roster.Store(&members)
	host := &KCPHost{KCPListener: &KCPListener{pq: pqOptions{enabled: true, identity: clientID}}}
	router := &Router{host: host, ServerIdentity: NewServerIdentity(clientAddr)}
	active := false
	router.SetPQAuthActivation(func() bool { return active })
	peer := NewServerIdentity(serverAddr)
	legacy := &KCPConn{}
	hybrid := &KCPConn{pq: &pqSession{}}
	for _, conn := range []*KCPConn{legacy, hybrid} {
		if err := router.authorizePQMessage(conn, peer, pqTestMessageType); err != nil {
			t.Fatalf("pre-fork connection rejected: %v", err)
		}
	}

	active = true
	opts := host.pq.effective()
	if !router.PQAuthEnabled() || !opts.enabled || !opts.required || !opts.authenticate {
		t.Fatal("activation did not require a v2 handshake")
	}
	for _, conn := range []*KCPConn{legacy, hybrid} {
		if err := router.authorizePQMessage(conn, peer, pqTestMessageType); !errors.Is(err, errPQRequired) {
			t.Fatalf("post-fork message accepted on an earlier session: %v", err)
		}
	}

	client, _, clientErr, serverErr := runPQTestOptions(t, opts, authOptions(serverID), serverAddr)
	if clientErr != nil || serverErr != nil {
		t.Fatalf("replacement handshake: client %v, server %v", clientErr, serverErr)
	}
	if err := router.authorizePQMessage(client, peer, pqTestMessageType); err != nil {
		t.Fatalf("replacement session rejected after activation: %v", err)
	}
}

func TestRnetMLDSAAuth(t *testing.T) {
	clientID, serverID := testPQAuthIdentity(t), testPQAuthIdentity(t)
	const clientAddr, serverAddr = "127.0.0.1:8000", "127.0.0.1:8001"
	roster := []PQAuthMember{clientID.member(clientAddr), serverID.member(serverAddr)}
	clientID.roster.Store(&roster)
	serverID.roster.Store(&roster)

	client, server, clientErr, serverErr := runPQTestOptions(t, authOptions(clientID), authOptions(serverID), serverAddr)
	if clientErr != nil || serverErr != nil {
		t.Fatalf("v2 handshake: client %v, server %v", clientErr, serverErr)
	}
	if !bytes.Equal(client.pq.auth.peerKey, roster[1].MLDSAKey) || !bytes.Equal(server.pq.auth.peerKey, roster[0].MLDSAKey) {
		t.Fatal("committee session did not bind both registered identities")
	}
	exchangePQTestMessage(t, client, server, 1)
	exchangePQTestMessage(t, server, client, 2)

	router := &Router{ServerIdentity: NewServerIdentity(clientAddr)}
	peer := NewServerIdentity(serverAddr)
	if err := router.authorizePQMessage(client, peer, pqTestMessageType); err != nil {
		t.Fatalf("authorized session rejected: %v", err)
	}
	if err := router.authorizePQMessage(client, NewServerIdentity(clientAddr), pqTestMessageType); !errors.Is(err, errPQIdentity) {
		t.Fatalf("authenticated member accepted at another member address: %v", err)
	}
	rotated := []PQAuthMember{roster[0], testPQAuthIdentity(t).member(serverAddr)}
	clientID.roster.Store(&rotated)
	if err := router.authorizePQMessage(client, peer, pqTestMessageType); !errors.Is(err, errPQIdentity) {
		t.Fatalf("session from removed member still authorized: %v", err)
	}
	clientID.roster.Store(&roster)
	clientID.local.Store(nil)
	if err := router.authorizePQMessage(client, peer, pqTestMessageType); !errors.Is(err, errPQIdentity) {
		t.Fatalf("session remained authorized after local signer stopped: %v", err)
	}
}

func TestRnetMLDSAAuthRejectsDowngradeAndMismatchedKeys(t *testing.T) {
	const clientAddr, serverAddr = "127.0.0.1:8000", "127.0.0.1:8001"
	for _, tc := range []struct {
		name    string
		prepare func(client, server *pqAuthTestIdentity, roster []PQAuthMember) (pqOptions, pqOptions, string)
	}{
		{"BLS client to v2 server", func(client, server *pqAuthTestIdentity, _ []PQAuthMember) (pqOptions, pqOptions, string) {
			return pqOptions{enabled: true, identity: client}, authOptions(server), serverAddr
		}},
		{"v2 client to BLS server", func(client, server *pqAuthTestIdentity, _ []PQAuthMember) (pqOptions, pqOptions, string) {
			return authOptions(client), pqOptions{enabled: true, identity: server}, serverAddr
		}},
		{"wrong chain", func(client, server *pqAuthTestIdentity, _ []PQAuthMember) (pqOptions, pqOptions, string) {
			client.chain = [32]byte{2}
			return authOptions(client), authOptions(server), serverAddr
		}},
		{"wrong key for server identity", func(client, server *pqAuthTestIdentity, roster []PQAuthMember) (pqOptions, pqOptions, string) {
			changed := []PQAuthMember{roster[0], roster[1]}
			changed[1].MLDSAKey = roster[0].MLDSAKey
			client.roster.Store(&changed)
			return authOptions(client), authOptions(server), serverAddr
		}},
		{"wrong key for client identity", func(client, server *pqAuthTestIdentity, roster []PQAuthMember) (pqOptions, pqOptions, string) {
			changed := []PQAuthMember{roster[0], roster[1]}
			changed[0].MLDSAKey = roster[1].MLDSAKey
			server.roster.Store(&changed)
			return authOptions(client), authOptions(server), serverAddr
		}},
		{"wrong server address", func(client, server *pqAuthTestIdentity, _ []PQAuthMember) (pqOptions, pqOptions, string) {
			return authOptions(client), authOptions(server), clientAddr
		}},
		{"unregistered server using committee address", func(client, server *pqAuthTestIdentity, roster []PQAuthMember) (pqOptions, pqOptions, string) {
			current := []PQAuthMember{roster[0]}
			server.roster.Store(&current)
			return authOptions(client), authOptions(server), serverAddr
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientID, serverID := testPQAuthIdentity(t), testPQAuthIdentity(t)
			roster := []PQAuthMember{clientID.member(clientAddr), serverID.member(serverAddr)}
			clientID.roster.Store(&roster)
			serverID.roster.Store(&roster)
			clientOpts, serverOpts, target := tc.prepare(clientID, serverID, roster)
			client, server, clientErr, serverErr := runPQTestOptions(t, clientOpts, serverOpts, target)
			if clientErr == nil || serverErr == nil || client.pq != nil || server.pq != nil || errors.Is(clientErr, errPQNoReply) {
				t.Fatalf("invalid authentication established a session or allowed fallback: client=%v server=%v", clientErr, serverErr)
			}
		})
	}
}

type pqReachabilityTestMessage struct{ Number uint64 }

var pqReachabilityTestType = RegisterMessage(pqReachabilityTestMessage{})

func TestKCPMLDSACandidateReachabilityOnly(t *testing.T) {
	newRouter := func(id *pqAuthTestIdentity) *Router {
		t.Helper()
		address := "127.0.0.1:0"
		router, err := NewKCPRouterWithListenAddr(NewServerIdentity(address), address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { router.Stop() })
		router.ServerIdentity = NewServerIdentity(router.address.NetworkAddress())
		router.host.(*KCPHost).pq = authOptions(id)
		router.SetPQReachabilityMessage(pqReachabilityTestType)
		return router
	}
	validatorID, candidateID := testPQAuthIdentity(t), testPQAuthIdentity(t)
	validator, candidate := newRouter(validatorID), newRouter(candidateID)
	roster := []PQAuthMember{validatorID.member(validator.ServerIdentity.Address.NetworkAddress())}
	validatorID.roster.Store(&roster)
	candidateID.roster.Store(&roster)

	candidate.RegisterProcessorFunc(pqReachabilityTestType, func(env *Envelope) {
		if env.ReplyToProbe != nil && !env.ProbeResponse {
			if err := env.ReplyToProbe(&pqReachabilityTestMessage{Number: 2}); err != nil {
				t.Error(err)
			}
		}
	})
	reply := make(chan *Envelope, 1)
	validator.RegisterProcessorFunc(pqReachabilityTestType, func(env *Envelope) { reply <- env })
	validator.RegisterProcessorFunc(pqTestMessageType, func(*Envelope) {
		t.Error("anonymous candidate message reached committee application")
	})

	go validator.Start()
	go candidate.Start()

	if _, err := validator.Send(candidate.ServerIdentity, &pqReachabilityTestMessage{Number: 1}, true); err != nil {
		t.Fatal(err)
	}
	select {
	case env := <-reply:
		if !env.ProbeResponse || env.ServerIdentity.ID != candidate.ServerIdentity.ID || env.Msg.(*pqReachabilityTestMessage).Number != 2 {
			t.Fatal("response was not associated with the original reachability connection")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("candidate reachability response did not arrive")
	}

	if _, err := candidate.Send(validator.ServerIdentity, &pqTestMessage{Number: 3}, false); !errors.Is(err, errPQIdentity) {
		t.Fatalf("anonymous candidate sent beyond the reachability protocol: %v", err)
	}
}
