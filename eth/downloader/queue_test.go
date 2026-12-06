package downloader

import (
	"math/big"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/types"
)

func TestSkeletonContinuesFromParentOfShortResponse(t *testing.T) {
	const first = 100
	var parent common.Hash
	ascending := make([]*types.Header, MaxHeaderFetch)
	for i := range ascending {
		header := &types.Header{Number: big.NewInt(int64(first + i)), ParentHash: parent}
		ascending[i] = header
		parent = header.Hash()
	}
	q := newQueue(blockCacheItems)
	q.ScheduleSkeleton(first, ascending[MaxHeaderFetch-1:])
	processor := make(chan []*types.Header, 1)
	peer := &peerConnection{id: "first"}
	request := q.ReserveHeaders(peer, MaxHeaderFetch)
	if request == nil || request.headerTask.end != parent || request.headerTask.remaining != MaxHeaderFetch {
		t.Fatalf("unexpected first request: %+v", request)
	}

	invalid := *ascending[MaxHeaderFetch-2]
	invalid.Extra = []byte{1}
	if accepted, err := q.DeliverHeaders(peer.id, []*types.Header{ascending[MaxHeaderFetch-1], &invalid}, processor); accepted != 0 || err == nil {
		t.Fatalf("mismatched hash was accepted: count %d, err %v", accepted, err)
	}
	if q.headerResults[MaxHeaderFetch-1] != nil || len(processor) != 0 {
		t.Fatal("an invalid batch contributed headers")
	}
	if request := q.ReserveHeaders(peer, MaxHeaderFetch); request != nil {
		t.Fatal("the failed batch was assigned to the same peer")
	}

	const short = 7
	peer = &peerConnection{id: "second"}
	for remaining := MaxHeaderFetch; remaining > 0; {
		request := q.ReserveHeaders(peer, MaxHeaderFetch)
		if request == nil || request.headerTask.end != ascending[remaining-1].Hash() || request.headerTask.remaining != remaining {
			t.Fatalf("unexpected continuation with %d remaining: %+v", remaining, request)
		}
		batch := make([]*types.Header, min(short, remaining))
		for i := range batch {
			batch[i] = ascending[remaining-1-i]
		}
		if accepted, err := q.DeliverHeaders(peer.id, batch, processor); accepted != len(batch) || err != nil {
			t.Fatalf("valid batch: accepted %d of %d, err %v", accepted, len(batch), err)
		}
		remaining -= len(batch)
		if remaining > 0 && len(processor) != 0 {
			t.Fatal("an incomplete section was sent to the processor")
		}
	}
	select {
	case completed := <-processor:
		if len(completed) != len(ascending) {
			t.Fatalf("got %d headers, want %d", len(completed), len(ascending))
		}
		for i, header := range completed {
			if header != ascending[i] {
				t.Fatalf("wrong header at index %d", i)
			}
		}
	default:
		t.Fatal("completed skeleton section was not sent to the processor")
	}
}
