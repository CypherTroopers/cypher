package hotstuff

import (
	"bytes"
	"fmt"
	"testing"
)

// Losing one Decide while another replica is offline leaves no height with a
// quorum. The next round's NewView must recover the already decided value from
// an advanced replica, without asking the remaining replicas to vote again.
func TestPQFinalityRecoveryWithSplitActiveQuorum(t *testing.T) {
	for _, pqOnly := range []bool{false, true} {
		t.Run(fmt.Sprintf("pqOnly=%v", pqOnly), func(t *testing.T) {
			c := newPQFinalityCluster(t, pqOnly)
			c.drop = func(target int, msg *HotstuffMessage) bool {
				return target == 3 || (target == 2 && msg.Code == MsgDecide)
			}
			c.start(0, 1, 2)
			c.drain()
			for _, index := range []int{0, 1} {
				if c.apps[index].currentN != 11 || c.apps[index].onViewDoneCalls != 1 {
					t.Fatalf("advanced replica %d did not finalize", index)
				}
			}
			if c.apps[2].currentN != 10 || c.apps[2].finalized != nil || len(c.nodes[2].pqFinality.record.Locked) == 0 {
				t.Fatal("lagging replica must be locked at the preceding height")
			}
			if c.apps[3].finalized != nil {
				t.Fatal("offline replica received a decision")
			}

			// Model a canonical committee transition on the responder. Recovery
			// must authenticate the old NewView from its captured committee,
			// rather than the responder's new current roster.
			c.apps[1].publicKeys = nil
			c.apps[1].pqCommittee = &PQVoteCommittee{PublicKeys: make(map[string][]byte)}
			c.drop = func(target int, _ *HotstuffMessage) bool { return target == 3 }
			before := len(c.delivered)
			if err := c.nodes[2].HandleMessage(&HotstuffMessage{Code: MsgNextView}); err != nil {
				t.Fatal(err)
			}
			c.drain()
			if c.apps[2].currentN != 11 || c.apps[2].onViewDoneCalls != 1 ||
				c.apps[2].finalized.Round != 1 || !bytes.Equal(c.apps[2].finalized.State, c.apps[0].finalized.State) {
				t.Fatal("split active quorum failed to recover the original decision")
			}
			for _, delivery := range c.delivered[before:] {
				if delivery.message.Code != MsgNewView && delivery.message.Code != MsgDecide {
					t.Fatalf("recovery attempted new voting: %s", ReadableMsgType(delivery.message.Code))
				}
			}
		})
	}
}
