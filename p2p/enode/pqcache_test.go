package enode

import (
	"bytes"
	"net"
	"strings"
	"testing"

	"github.com/cypherium/cypher/rlp"
)

func TestPQEndpointCacheDomainAndCorruption(t *testing.T) {
	db, err := OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	domain := bytes.Repeat([]byte{1}, 32)
	otherDomain := bytes.Repeat([]byte{2}, 32)
	node := NewPQEndpoint(ID{1}, net.IPv4(127, 0, 0, 1), 30303)
	if err := db.StorePQEndpoints(domain, []*Node{node}); err != nil {
		t.Fatal(err)
	}
	loaded, err := db.PQEndpoints(domain)
	if err != nil || len(loaded) != 1 || loaded[0].ID() != node.ID() {
		t.Fatalf("cache round trip failed: %v", err)
	}
	if loaded, err := db.PQEndpoints(otherDomain); err != nil || len(loaded) != 0 {
		t.Fatalf("dial hints crossed network domains: %v", err)
	}
	key, _ := pqCacheKey(domain)
	encoded, _ := rlp.EncodeToBytes([]string{"pqenode://invalid", strings.Repeat("x", maxPQEndpointURLSize+1), node.String(), node.String()})
	if err := db.lvl.Put(key, encoded, nil); err != nil {
		t.Fatal(err)
	}
	if loaded, err := db.PQEndpoints(domain); err != nil || len(loaded) != 1 || loaded[0].ID() != node.ID() {
		t.Fatalf("bad individual entries were not skipped: %v", err)
	}
	if err := db.lvl.Put(key, []byte{0xff}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.PQEndpoints(domain); err == nil {
		t.Fatal("corrupt framing was accepted")
	}
}

func TestPQEndpointCacheBounds(t *testing.T) {
	db, err := OpenDB("")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	domain := bytes.Repeat([]byte{1}, 32)
	nodes := make([]*Node, MaxCachedPQEndpoints+1)
	for i := range nodes {
		nodes[i] = NewPQEndpoint(ID{byte(i + 1)}, net.IPv4(127, 0, 0, 1), 30303)
	}
	if err := db.StorePQEndpoints(domain, nodes); err == nil {
		t.Fatal("cache exceeded its global count limit")
	}
	if err := db.StorePQEndpoints(domain, nodes[:MaxCachedPQEndpoints]); err != nil {
		t.Fatal(err)
	}
	if err := db.StorePQEndpoints(domain[:31], nodes[:1]); err == nil {
		t.Fatal("invalid domain accepted")
	}
	key, _ := pqCacheKey(domain)
	if err := db.lvl.Put(key, make([]byte, maxPQEndpointCache+1), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.PQEndpoints(domain); err == nil {
		t.Fatal("oversized cache accepted")
	}
}
