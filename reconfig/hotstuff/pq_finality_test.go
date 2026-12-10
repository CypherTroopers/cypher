package hotstuff

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/crypto/bls"
	"github.com/cypherium/cypher/rlp"
	"go.dedis.ch/protobuf"
)

type pqDelivery struct {
	target  int
	message *HotstuffMessage
}

type pqFinalityCluster struct {
	t         *testing.T
	nodes     []*HotstuffProtocolManager
	apps      []*pqFinalityTestApplication
	classical []*bls.SecretKey
	quantum   []*mldsa.PrivateKey
	queue     []pqDelivery
	delivered []pqDelivery
	drop      func(int, *HotstuffMessage) bool
}

type pqFinalityTestApplication struct {
	*testApplication
	cluster          *pqFinalityCluster
	index            int
	journal          []byte
	storageErr       error
	stored           []pqFinalityRecord
	candidateReports [][]byte
	syncRequests     int
}

func newPQFinalityCluster(t *testing.T, pqOnly bool) *pqFinalityCluster {
	t.Helper()
	c := &pqFinalityCluster{t: t}
	var public []*bls.PublicKey
	var ids []string
	committee := &PQVoteCommittee{Domain: NewPQVoteDomain(common.Hash{1}, big.NewInt(16166), common.Hash{2}), PublicKeys: make(map[string][]byte)}
	for i := 0; i < 4; i++ {
		secret, key := newTestKey(t)
		pq, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		c.classical, c.quantum = append(c.classical, secret), append(c.quantum, pq)
		public, ids = append(public, key), append(ids, fmt.Sprintf("replica-%d", i))
		committee.PublicKeys[string(key.Serialize())] = pq.PublicKey().Bytes()
	}
	for i := 0; i < 4; i++ {
		app := &pqFinalityTestApplication{testApplication: &testApplication{self: ids[i], currentN: 10, current: []byte("canonical parent"), leader: ids[0], publicKeys: public, memberIDs: ids, pqCommittee: committee, pqFork: 10, proposeT: []byte("proposal X")}, cluster: c, index: i}
		if pqOnly {
			app.pqDefault = 10
		}
		manager := NewHotstuffProtocolManager(app, c.classical[i], public[i])
		manager.SetPQSigningKey(c.quantum[i])
		c.apps, c.nodes = append(c.apps, app), append(c.nodes, manager)
	}
	return c
}

func (a *pqFinalityTestApplication) PQFinalityView(height, round uint64) ([]byte, string, error) {
	if height != a.currentN || round == 0 {
		return nil, "", ErrFinalityRound
	}
	return []byte(fmt.Sprintf("canonical-parent-%d-round-%d", height, round)), a.memberIDs[(round-1)%uint64(len(a.memberIDs))], nil
}
func (a *pqFinalityTestApplication) OnNewView(view []byte, candidates [][]byte) error {
	a.candidateReports = nil
	for _, candidate := range candidates {
		a.candidateReports = append(a.candidateReports, bytes.Clone(candidate))
	}
	return a.testApplication.OnNewView(view, candidates)
}
func (a *pqFinalityTestApplication) RequestPQFinalitySync() { a.syncRequests++ }

func (a *pqFinalityTestApplication) LoadPQFinalityState(_ []byte) ([]byte, error) {
	return bytes.Clone(a.journal), a.storageErr
}
func (a *pqFinalityTestApplication) SavePQFinalityState(_ []byte, data []byte) error {
	if a.storageErr != nil {
		return a.storageErr
	}
	var record pqFinalityRecord
	if err := rlp.DecodeBytes(data, &record); err != nil {
		return err
	}
	a.stored = append(a.stored, record)
	a.journal = bytes.Clone(data)
	return nil
}
func (a *pqFinalityTestApplication) Write(id string, msg *HotstuffMessage) error {
	for target, member := range a.memberIDs {
		if id == member {
			a.cluster.queue = append(a.cluster.queue, pqDelivery{target, msg})
			return nil
		}
	}
	return ErrInvalidReplica
}
func (a *pqFinalityTestApplication) Broadcast(msg *HotstuffMessage) []error {
	for target := range a.memberIDs {
		a.cluster.queue = append(a.cluster.queue, pqDelivery{target, msg})
	}
	return nil
}
func (a *pqFinalityTestApplication) OnViewDone(state *SignedState) error {
	if state == nil {
		return ErrInvalidProposal
	}
	a.finalized, a.onViewDoneCalls = state, a.onViewDoneCalls+1
	a.currentN++
	return nil
}

func (c *pqFinalityCluster) start(indices ...int) {
	c.t.Helper()
	for _, index := range indices {
		if err := c.nodes[index].HandleMessage(&HotstuffMessage{Code: MsgStartNewView}); err != nil {
			c.t.Fatal(err)
		}
	}
}
func (c *pqFinalityCluster) drain() {
	c.t.Helper()
	for steps := 0; len(c.queue) != 0; steps++ {
		if steps > 2000 {
			c.t.Fatal("protocol did not quiesce")
		}
		delivery := c.queue[0]
		c.queue = c.queue[1:]
		if c.drop != nil && c.drop(delivery.target, delivery.message) {
			continue
		}
		c.delivered = append(c.delivered, delivery)
		err := c.nodes[delivery.target].HandleMessage(delivery.message)
		if err != nil && !errors.Is(err, ErrViewIdNotMatch) && !errors.Is(err, ErrFinalityRound) {
			c.t.Fatalf("deliver %s to %d: %v", ReadableMsgType(delivery.message.Code), delivery.target, err)
		}
	}
}

func TestPQFinalityThreePhaseCommit(t *testing.T) {
	for _, pqOnly := range []bool{false, true} {
		t.Run(fmt.Sprintf("pqOnly=%v", pqOnly), func(t *testing.T) {
			c := newPQFinalityCluster(t, pqOnly)
			c.start(0, 1, 2, 3)
			c.drain()
			for i, app := range c.apps {
				if app.onViewDoneCalls != 1 || app.finalized.Round != 1 {
					t.Fatalf("replica %d did not finalize exactly once", i)
				}
				state := types.FinalityVoteState(1, app.finalized.State)
				if pqOnly {
					if len(app.finalized.Sign) != 0 || !VerifyPQOnlyQC(app.finalized.PqQC, app.finalized.Mask, state, app.publicKeys, app.pqCommittee, 10, PQVoteTContext) {
						t.Fatal("invalid PQ finality certificate")
					}
				} else if !VerifyDualQC(app.finalized.Sign, app.finalized.PqQC, app.finalized.Mask, state, app.publicKeys, app.pqCommittee, 10, PQVoteTContext) {
					t.Fatal("invalid dual finality certificate")
				}
				var record pqFinalityRecord
				if rlp.DecodeBytes(app.journal, &record) != nil || len(record.Locked) == 0 || record.Votes[pqCommitPhase-1] == (common.Hash{}) {
					t.Fatal("commit vote was not durably locked")
				}
			}
			phases := map[uint32]bool{}
			for _, delivery := range c.delivered {
				phases[delivery.message.Code] = true
			}
			for _, code := range []uint32{MsgPrepare, MsgVotePrepare, MsgPreCommit, MsgVotePreCommit, MsgCommit, MsgVoteCommit, MsgDecide} {
				if !phases[code] {
					t.Fatalf("missing protocol phase %s", ReadableMsgType(code))
				}
			}
		})
	}
}

func TestPQFinalityProgressWithUnavailableReplica(t *testing.T) {
	c := newPQFinalityCluster(t, false)
	c.drop = func(target int, _ *HotstuffMessage) bool { return target == 3 }
	c.start(0, 1, 2)
	c.drain()
	for i := 0; i < 3; i++ {
		if c.apps[i].onViewDoneCalls != 1 {
			t.Fatalf("replica %d did not commit with one unavailable peer", i)
		}
	}
}

func TestPQFinalityRoundChangeRetainsPreparedValue(t *testing.T) {
	c := newPQFinalityCluster(t, false)
	c.drop = func(_ int, msg *HotstuffMessage) bool { return msg.Code == MsgCommit || msg.Code == MsgDecide }
	c.start(0, 1, 2, 3)
	c.drain()
	for _, app := range c.apps {
		if app.onViewDoneCalls != 0 {
			t.Fatal("prepared value was finalized early")
		}
		app.proposeT = []byte("conflicting fresh proposal Y")
	}
	c.drop = nil
	for i := range c.nodes {
		if err := c.nodes[i].HandleMessage(&HotstuffMessage{Code: MsgNextView}); err != nil {
			t.Fatal(err)
		}
	}
	c.drain()
	for i, app := range c.apps {
		if app.finalized == nil || app.finalized.Round != 2 || !bytes.Equal(app.finalized.State, []byte("proposal X")) {
			t.Fatalf("replica %d replaced the highest prepared value", i)
		}
	}
}

func TestPQFinalityPreparedVotesAreNotFinalCertificates(t *testing.T) {
	c := newPQFinalityCluster(t, false)
	c.drop = func(_ int, msg *HotstuffMessage) bool { return msg.Code == MsgPreCommit }
	c.start(0, 1, 2, 3)
	c.drain()
	s := c.nodes[0].pqFinality
	qc, err := c.nodes[0].finalityQC(s, pqPreparePhase, 1, []byte("proposal X"), s.round.votes[0], finalityProposalBinding(s.round.proposal.Origin, s.round.proposal.Extra))
	if err != nil {
		t.Fatal(err)
	}
	for _, phase := range []uint64{pqPreCommitPhase, pqCommitPhase} {
		copy := *qc
		copy.Phase = phase
		if c.nodes[0].verifyFinalityQC(s, &copy, []byte("proposal X")) {
			t.Fatal("prepare signatures accepted for another phase")
		}
	}
	qc.Round++
	if c.nodes[0].verifyFinalityQC(s, qc, []byte("proposal X")) {
		t.Fatal("signatures accepted in a different round")
	}
}

func TestPQFinalityJournalPreventsRestartEquivocation(t *testing.T) {
	c := newPQFinalityCluster(t, false)
	c.drop = func(_ int, msg *HotstuffMessage) bool { return msg.Code == MsgPreCommit }
	c.start(0, 1, 2, 3)
	c.drain()
	app := c.apps[1]
	restarted := NewHotstuffProtocolManager(app, c.classical[1], app.publicKeys[1])
	restarted.SetPQSigningKey(c.quantum[1])
	s, err := restarted.ensurePQFinality()
	if err != nil {
		t.Fatal(err)
	}
	other := &pqFinalityWire{Round: 1, Proposal: []byte("proposal Y"), Value: crypto.Keccak256Hash([]byte("proposal Y"))}
	if err := restarted.sendFinalityVote(s, other, pqPreparePhase); !errors.Is(err, ErrFinalityEquivocation) {
		t.Fatalf("restart allowed a conflicting vote: %v", err)
	}
	if err := restarted.advanceFinalityRound(s, 2); err != nil {
		t.Fatal(err)
	}
	other.Round = 1
	if err := restarted.sendFinalityVote(s, other, pqPreparePhase); !errors.Is(err, ErrFinalityRound) {
		t.Fatalf("lower-round vote accepted: %v", err)
	}
}

func TestPQFinalityStorageFailurePreventsSigning(t *testing.T) {
	c := newPQFinalityCluster(t, false)
	s, err := c.nodes[0].ensurePQFinality()
	if err != nil {
		t.Fatal(err)
	}
	c.apps[0].storageErr = errors.New("fsync failed")
	wire := &pqFinalityWire{Round: 1, Proposal: []byte("X"), Value: crypto.Keccak256Hash([]byte("X"))}
	before := len(c.queue)
	if err := c.nodes[0].sendFinalityVote(s, wire, pqPreparePhase); !errors.Is(err, ErrFinalityStorage) {
		t.Fatalf("failed storage permitted voting: %v", err)
	}
	if len(c.queue) != before {
		t.Fatal("signature escaped before durable storage")
	}
	c.apps[0].storageErr = nil
	if _, err := c.nodes[0].ensurePQFinality(); !errors.Is(err, ErrFinalityStorage) {
		t.Fatal("uncertain journal outcome did not stop signing")
	}
}

func TestPQFinalityLeaderFailureMakesProgress(t *testing.T) {
	c := newPQFinalityCluster(t, false)
	c.drop = func(target int, msg *HotstuffMessage) bool { return target == 0 || msg.Id == "replica-0" }
	c.start(1, 2, 3)
	c.drain()
	for _, i := range []int{1, 2, 3} {
		if err := c.nodes[i].HandleMessage(&HotstuffMessage{Code: MsgNextView}); err != nil {
			t.Fatal(err)
		}
	}
	c.drain()
	for _, i := range []int{1, 2, 3} {
		if c.apps[i].finalized == nil || c.apps[i].finalized.Round != 2 {
			t.Fatalf("replica %d failed to progress after the leader stopped", i)
		}
	}
}

func TestPQFinalityPartialDecideCannotChooseConflictingValue(t *testing.T) {
	c := newPQFinalityCluster(t, false)
	c.drop = func(target int, msg *HotstuffMessage) bool { return msg.Code == MsgDecide && target != 3 }
	c.start(0, 1, 2, 3)
	c.drain()
	if c.apps[3].finalized == nil {
		t.Fatal("control replica did not receive the first decision")
	}
	for _, i := range []int{0, 1, 2} {
		if c.apps[i].finalized != nil {
			t.Fatal("Decide filter failed")
		}
		c.apps[i].proposeT = []byte("conflicting proposal Y")
		// A crash must not erase the prepared proof or locked certificate.
		manager := NewHotstuffProtocolManager(c.apps[i], c.classical[i], c.apps[i].publicKeys[i])
		manager.SetPQSigningKey(c.quantum[i])
		c.nodes[i] = manager
	}
	c.drop = func(target int, _ *HotstuffMessage) bool { return target == 3 }
	for _, i := range []int{0, 1, 2} {
		if err := c.nodes[i].HandleMessage(&HotstuffMessage{Code: MsgNextView}); err != nil {
			t.Fatal(err)
		}
	}
	c.drain()
	for _, app := range c.apps {
		if app.finalized == nil || !bytes.Equal(app.finalized.State, []byte("proposal X")) {
			t.Fatal("partial delivery and restart changed the decided value")
		}
	}
}

func TestPQFinalityLockedReplicaRejectsUnjustifiedProposal(t *testing.T) {
	c := newPQFinalityCluster(t, false)
	c.drop = func(_ int, msg *HotstuffMessage) bool { return msg.Code == MsgVoteCommit }
	c.start(0, 1, 2, 3)
	c.drain()
	for _, node := range c.nodes {
		if len(node.pqFinality.record.Locked) == 0 {
			t.Fatal("replica did not lock before commit vote")
		}
	}
	// Restart the locked replica before the next leader tries to equivocate.
	manager := NewHotstuffProtocolManager(c.apps[0], c.classical[0], c.apps[0].publicKeys[0])
	manager.SetPQSigningKey(c.quantum[0])
	c.nodes[0] = manager
	c.drop = nil
	for _, node := range c.nodes {
		if err := node.HandleMessage(&HotstuffMessage{Code: MsgNextView}); err != nil {
			t.Fatal(err)
		}
	}
	var prepared *HotstuffMessage
	for len(c.queue) != 0 {
		delivery := c.queue[0]
		c.queue = c.queue[1:]
		if delivery.message.Code == MsgPrepare {
			prepared = delivery.message
			break
		}
		if err := c.nodes[delivery.target].HandleMessage(delivery.message); err != nil {
			t.Fatal(err)
		}
	}
	if prepared == nil {
		t.Fatal("next leader did not produce a prepare")
	}
	wire, err := decodeFinalityWire(*prepared.Finality)
	if err != nil {
		t.Fatal(err)
	}
	wire.Proposal, wire.Value, wire.Justify = []byte("proposal Y"), crypto.Keccak256Hash([]byte("proposal Y")), nil
	wire.Origin, _, err = c.apps[1].PQFinalityView(10, 2)
	if err != nil {
		t.Fatal(err)
	}
	forgedByLeader, err := c.nodes[1].finalityMessage(c.nodes[1].pqFinality, MsgPrepare, wire, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.nodes[0].HandleMessage(forgedByLeader); !errors.Is(err, ErrFinalityEquivocation) {
		t.Fatalf("locked replica accepted the next leader's conflicting value: %v", err)
	}
}

func TestPQFinalityCommitCanRecoverWithoutEarlierBroadcasts(t *testing.T) {
	c := newPQFinalityCluster(t, false)
	c.drop = func(target int, msg *HotstuffMessage) bool {
		return target == 3 && (msg.Code == MsgPrepare || msg.Code == MsgPreCommit)
	}
	c.start(0, 1, 2, 3)
	c.drain()
	if c.apps[3].finalized == nil {
		t.Fatal("replica could not verify a later phase carrying its proofs")
	}
	var record pqFinalityRecord
	if err := rlp.DecodeBytes(c.apps[3].journal, &record); err != nil {
		t.Fatal(err)
	}
	if record.Votes[0] != (common.Hash{}) || record.Votes[1] != (common.Hash{}) || record.Votes[2] == (common.Hash{}) {
		t.Fatal("recovery did not use the proof-carrying commit phase")
	}
}

func TestPQFinalityWireRoundTrip(t *testing.T) {
	c := newPQFinalityCluster(t, false)
	c.start(0)
	message := c.queue[0].message
	encoded, err := protobuf.Encode(message)
	if err != nil {
		t.Fatal(err)
	}
	var decoded HotstuffMessage
	if err := protobuf.Decode(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Finality == nil || !bytes.Equal(*decoded.Finality, *message.Finality) {
		t.Fatal("protobuf lost the finality payload")
	}
	if err := c.nodes[0].HandleMessage(&decoded); err != nil {
		t.Fatal(err)
	}
	bad, err := decodeFinalityWire(*decoded.Finality)
	if err != nil {
		t.Fatal(err)
	}
	bad.Extra = []byte("tampered report")
	data := finalityEncode(bad)
	decoded.Finality = &data
	if err := c.nodes[0].HandleMessage(&decoded); !errors.Is(err, ErrInvalidPQVote) {
		t.Fatalf("modified NewView report was not rejected: %v", err)
	}
}

func TestPQFinalityFreshProposalMustUseScheduledOrigin(t *testing.T) {
	c := newPQFinalityCluster(t, false)
	c.drop = func(target int, msg *HotstuffMessage) bool {
		return msg.Code == MsgVotePrepare || (target == 3 && msg.Code == MsgPrepare)
	}
	c.start(0, 1, 2, 3)
	c.drain()
	wire, err := decodeFinalityWire(*c.nodes[0].pqFinality.round.last.Finality)
	if err != nil {
		t.Fatal(err)
	}
	wire.Origin, _, err = c.apps[0].PQFinalityView(10, 2)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := c.nodes[0].finalityMessage(c.nodes[0].pqFinality, MsgPrepare, wire, true)
	if err != nil {
		t.Fatal(err)
	}
	before := c.apps[3].onProposeCalls
	if err := c.nodes[3].HandleMessage(forged); !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("fresh proposal accepted another round's origin: %v", err)
	}
	if c.apps[3].onProposeCalls != before {
		t.Fatal("wrong Origin reached application validation before rejection")
	}
	if c.nodes[3].pqFinality.record.Votes[0] != (common.Hash{}) {
		t.Fatal("invalid fresh origin caused a durable vote")
	}
}

func TestPQFinalityPreparedMetadataCannotBeReplaced(t *testing.T) {
	c := newPQFinalityCluster(t, false)
	c.drop = func(_ int, msg *HotstuffMessage) bool { return msg.Code == MsgVotePreCommit }
	c.start(0, 1, 2, 3)
	c.drain()
	original := c.nodes[0].pqFinality.round.last
	if original.Code != MsgPreCommit {
		t.Fatal("fixture did not reach prepared state")
	}
	for _, field := range []string{"origin", "extra"} {
		t.Run(field, func(t *testing.T) {
			wire, err := decodeFinalityWire(*original.Finality)
			if err != nil {
				t.Fatal(err)
			}
			if field == "origin" {
				wire.Origin = []byte("different validation view")
			} else {
				wire.Extra = []byte("different candidate")
			}
			forged, err := c.nodes[0].finalityMessage(c.nodes[0].pqFinality, MsgPreCommit, wire, true)
			if err != nil {
				t.Fatal(err)
			}
			before := c.apps[3].onProposeCalls
			if err := c.nodes[3].HandleMessage(forged); !errors.Is(err, ErrInvalidPrepareQC) {
				t.Fatalf("valid leader seal replaced prepared metadata: %v", err)
			}
			if c.apps[3].onProposeCalls != before {
				t.Fatal("altered metadata reached application validation before rejection")
			}
		})
	}
}

func TestPQFinalityMalformedRoundEstablishment(t *testing.T) {
	c := newPQFinalityCluster(t, false)
	c.drop = func(_ int, msg *HotstuffMessage) bool { return msg.Code == MsgVotePrepare }
	c.start(0, 1, 2, 3)
	c.drain()
	message := c.nodes[0].pqFinality.round.last
	wire, err := decodeFinalityWire(*message.Finality)
	if err != nil {
		t.Fatal(err)
	}
	qc, err := decodeFinalityQC(wire.RoundQC)
	if err != nil {
		t.Fatal(err)
	}
	qc.Binding = common.Hash{1}
	wire.RoundQC = finalityEncode(qc)
	forged, err := c.nodes[0].finalityMessage(c.nodes[0].pqFinality, MsgPrepare, wire, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.nodes[3].HandleMessage(forged); !errors.Is(err, ErrInvalidHighQC) {
		t.Fatalf("round QC accepted forbidden proposal metadata: %v", err)
	}
}

func TestPQFinalityNewViewAuthenticatesPreparedMetadata(t *testing.T) {
	c := newPQFinalityCluster(t, false)
	c.drop = func(_ int, msg *HotstuffMessage) bool { return msg.Code == MsgVotePreCommit }
	c.start(0, 1, 2, 3)
	c.drain()
	if err := c.nodes[0].HandleMessage(&HotstuffMessage{Code: MsgNextView}); err != nil {
		t.Fatal(err)
	}
	message := c.queue[len(c.queue)-1].message
	for _, field := range []string{"origin", "stripped certificate", "unused certificate"} {
		t.Run(field, func(t *testing.T) {
			wire, err := decodeFinalityWire(*message.Finality)
			if err != nil {
				t.Fatal(err)
			}
			switch field {
			case "origin":
				wire.Origin = []byte("substituted validation origin")
			case "stripped certificate":
				wire.Justify = nil
			case "unused certificate":
				wire.Prepared = bytes.Clone(wire.Justify)
			}
			// Give the adversarial report a valid sender seal. Rejection must
			// come from its QC/metadata rules, not just stale authentication.
			forged, err := c.nodes[0].finalityMessage(c.nodes[0].pqFinality, MsgNewView, wire, true)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.nodes[1].HandleMessage(forged); !errors.Is(err, ErrInvalidHighQC) {
				t.Fatalf("malformed prepared NewView accepted: %v", err)
			}
			if c.nodes[1].pqFinality.record.Round != 1 {
				t.Fatal("one malformed report advanced the durable round")
			}
		})
	}
}

func TestPQFinalityAcceptsDelayedDecideAfterRoundAdvance(t *testing.T) {
	c := newPQFinalityCluster(t, false)
	var delayed *HotstuffMessage
	c.drop = func(_ int, msg *HotstuffMessage) bool {
		if msg.Code == MsgDecide {
			delayed = cloneHotstuffMessage(msg)
			return true
		}
		return false
	}
	c.start(0, 1, 2, 3)
	c.drain()
	if delayed == nil {
		t.Fatal("leader did not make a final certificate")
	}
	if err := c.nodes[3].HandleMessage(&HotstuffMessage{Code: MsgNextView}); err != nil {
		t.Fatal(err)
	}
	if err := c.nodes[3].HandleMessage(delayed); err != nil {
		t.Fatal(err)
	}
	if c.apps[3].finalized == nil || c.apps[3].finalized.Round != 1 || c.nodes[3].pqFinality.record.Round != 2 {
		t.Fatal("later round did not accept the certified earlier decision")
	}
}

func TestPQFinalityNewViewPreservesCandidateReports(t *testing.T) {
	c := newPQFinalityCluster(t, false)
	c.apps[1].extra = []byte("candidate from replica one")
	c.apps[2].extra = []byte("candidate from replica two")
	c.start(0, 1, 2)
	c.drain()
	candidates := c.apps[0].candidateReports
	if len(candidates) != 2 || !bytes.Equal(candidates[0], c.apps[1].extra) || !bytes.Equal(candidates[1], c.apps[2].extra) {
		t.Fatal("new leader did not receive the authenticated candidate reports")
	}
}

func TestPQFinalityFutureHeightRequestsBoundedSync(t *testing.T) {
	c := newPQFinalityCluster(t, false)
	c.start(0)
	message := cloneHotstuffMessage(c.queue[0].message)
	message.Number++
	for i := 0; i < 20; i++ {
		if err := c.nodes[1].HandleMessage(message); !errors.Is(err, ErrFutureState) {
			t.Fatalf("future-height traffic was not left to canonical sync: %v", err)
		}
	}
	if c.apps[1].syncRequests != 1 || len(c.apps[1].journal) != 0 || c.nodes[1].pqFinality != nil {
		t.Fatal("sync hint advanced finality state or was not rate limited")
	}
	message.Number += pendingFutureNumberWindow
	if err := c.nodes[1].HandleMessage(message); !errors.Is(err, ErrViewIdNotMatch) {
		t.Fatalf("out-of-window future traffic was not rejected: %v", err)
	}
}
