// Copyright 2020 The go-ethereum Authors
// This file is part of go-ethereum.
//
// go-ethereum is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// go-ethereum is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with go-ethereum. If not, see <http://www.gnu.org/licenses/>.

package downloader

import (
	"math/big"
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/log"
)

func TestPeerThroughputSorting(t *testing.T) {
	a := &peerConnection{
		id:               "a",
		headerThroughput: 1.25,
	}
	b := &peerConnection{
		id:               "b",
		headerThroughput: 1.21,
	}
	c := &peerConnection{
		id:               "c",
		headerThroughput: 1.23,
	}

	peers := []*peerConnection{a, b, c}
	tps := []float64{a.headerThroughput,
		b.headerThroughput, c.headerThroughput}
	sortPeers := &peerThroughputSort{peers, tps}
	sort.Sort(sortPeers)
	if got, exp := sortPeers.p[0].id, "a"; got != exp {
		t.Errorf("sort fail, got %v exp %v", got, exp)
	}
	if got, exp := sortPeers.p[1].id, "c"; got != exp {
		t.Errorf("sort fail, got %v exp %v", got, exp)
	}
	if got, exp := sortPeers.p[2].id, "b"; got != exp {
		t.Errorf("sort fail, got %v exp %v", got, exp)
	}

}

func TestEthMixedPeerSelection(t *testing.T) {
	d := &Downloader{peers: newPeerSet()}
	for version := 63; version <= 69; version++ {
		p := newPeerConnection(strconv.Itoa(version), version, nil, log.Root())
		if err := d.peers.Register(p); err != nil {
			t.Fatal(err)
		}
		if version >= 67 && p.FetchNodeData(nil) == nil {
			t.Fatalf("eth/%d accepted node data request", version)
		}
	}
	for _, idle := range []func() ([]*peerConnection, int){d.peers.HeaderIdlePeers, d.peers.BodyIdlePeers, d.peers.ReceiptIdlePeers} {
		if peers, total := idle(); total != 7 || len(peers) != total {
			t.Fatalf("wrong download peer set %d/%d", len(peers), total)
		}
	}
	peers, total := d.peers.NodeDataIdlePeers()
	if !d.HasStatePeers() || total != 4 || len(peers) != total {
		t.Fatalf("wrong state peer set %d/%d", len(peers), total)
	}
	for _, p := range peers {
		if p.version > 66 {
			t.Fatalf("invalid state peer %d", p.version)
		}
		if err := d.peers.Unregister(p.id); err != nil {
			t.Fatal(err)
		}
	}
	if d.HasStatePeers() || d.peers.Len() != 3 {
		t.Fatal("did not detect loss of all state peers")
	}
}

type limitedHistoryPeer struct{ Peer }

func (limitedHistoryPeer) EarliestBlock() uint64 { return 2 }

func TestEthHistoryRange(t *testing.T) {
	q := newQueue(16)
	q.Prepare(1, FastSync)
	first := &types.Header{Number: big.NewInt(1)}
	second := &types.Header{Number: big.NewInt(2), ParentHash: first.Hash()}
	q.Schedule([]*types.Header{first, second}, 1)
	limited := newPeerConnection("limited", 69, limitedHistoryPeer{}, log.Root())
	full := newPeerConnection("full", 66, nil, log.Root())
	for _, reserve := range []func(*peerConnection, int) (*fetchRequest, bool, bool){q.ReserveBodies, q.ReserveReceipts} {
		if req, _, _ := reserve(limited, 2); req == nil || len(req.Headers) != 1 || req.Headers[0] != second {
			t.Fatal("requested expired history")
		}
		if req, _, _ := reserve(full, 2); req == nil || len(req.Headers) != 1 || req.Headers[0] != first {
			t.Fatal("skipped history lost")
		}
	}
}

type stateTestPeer struct {
	Peer
	requested chan struct{}
}

func (p stateTestPeer) RequestNodeData([]common.Hash) error {
	close(p.requested)
	return nil
}

func TestEthStatePeerDisconnect(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	d := New(0, db, nil, nil, nil, nil, nil)
	defer d.Terminate()
	legacy := stateTestPeer{requested: make(chan struct{})}
	if err := d.RegisterPeer("legacy", 66, legacy); err != nil {
		t.Fatal(err)
	}
	if err := d.RegisterPeer("modern", 69, limitedHistoryPeer{}); err != nil {
		t.Fatal(err)
	}
	s := d.syncState(common.Hash{1})
	defer s.Cancel()
	select {
	case <-legacy.requested:
	case <-time.After(2 * time.Second):
		t.Fatal("missing eth/66 state request")
	}
	if err := d.UnregisterPeer("legacy"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.done:
		if s.Wait() != errNoPeers || d.peers.Peer("modern") == nil {
			t.Fatal("state sync did not preserve the eth/69 peer", s.Wait())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fast sync hung after the last state peer disconnected")
	}
}
