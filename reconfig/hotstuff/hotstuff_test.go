package hotstuff

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/consensus"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/crypto/bls"
	"go.dedis.ch/protobuf"
)

func TestMain(m *testing.M) {
	if err := bls.Init(bls.CurveFp254BNb); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

type testApplication struct {
	self        string
	currentN    uint64
	current     []byte
	leader      string
	publicKeys  []*bls.PublicKey
	memberIDs   []string
	pqCommittee *PQVoteCommittee
	pqFork      uint64
	pqDefault   uint64

	checkErr      error
	onNewViewErr  error
	onProposeErr  error
	onViewDoneErr error
	writeErr      error

	proposeK []byte
	proposeT []byte
	extra    []byte

	proposeCalls    int
	checkViewCalls  int
	onNewViewCalls  int
	onProposeCalls  int
	onProposeView   []byte
	onViewDoneCalls int
	finalized       *SignedState
	writes          []*HotstuffMessage
	writeIDs        []string
	writeResult     []error
	broadcasts      []*HotstuffMessage
	broadcastResult [][]error
}

type starkTestApplication struct {
	*testApplication
	fork   uint64
	verify STARKQCVerifier
	prove  STARKQCProver
}

func (a *starkTestApplication) STARKQCVerifier(height uint64) STARKQCVerifier {
	if height < a.fork {
		return nil
	}
	return a.verify
}

func (a *starkTestApplication) STARKQCProver(height uint64) STARKQCProver {
	if height < a.fork {
		return nil
	}
	return a.prove
}

func (a *starkTestApplication) CurrentState() ([]byte, string, uint64) {
	return a.current, a.leader, a.currentN
}

func TestSTARKLeaderKeepsConsensusResponsive(t *testing.T) {
	for _, scenario := range []string{"proof", "worker rejects", "view changes"} {
		t.Run(scenario, func(t *testing.T) {
			const height = 20
			app := &starkTestApplication{testApplication: &testApplication{
				self: "leader", currentN: height, leader: "leader", current: []byte("current view"), pqFork: 10, pqDefault: 12,
				pqCommittee: &PQVoteCommittee{PublicKeys: make(map[string][]byte)},
			}, fork: height}
			var votes []*VoteInfo
			for i := 0; i < 2; i++ {
				_, member := newTestKey(t)
				key, err := mldsa.GenerateKey(mldsa.MLDSA44())
				if err != nil {
					t.Fatal(err)
				}
				app.publicKeys = append(app.publicKeys, member)
				app.pqCommittee.PublicKeys[string(member.Serialize())] = key.PublicKey().Bytes()
				votes = append(votes, &VoteInfo{Index: i, PubKey: member,
					pqVote: &PqVote{TSig: bytes.Repeat([]byte{byte(i + 1)}, mldsa.MLDSA44SignatureSize)}})
			}
			proving := make(chan struct{})
			release := make(chan struct{})
			proof := []byte("test proof bytes")
			app.verify = func(_ STARKQCStatement, got []byte) error {
				if !bytes.Equal(got, proof) {
					return ErrInvalidPQQC
				}
				return nil
			}
			app.prove = func(ctx context.Context, statement STARKQCStatement, signatures []byte) ([]byte, error) {
				close(proving)
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-release:
				}
				if scenario == "worker rejects" || len(statement.PublicKeys) != 2 || !bytes.Equal(signatures, append(votes[0].pqVote.TSig, votes[1].pqVote.TSig...)) {
					return nil, ErrInvalidPQQC
				}
				return proof, nil
			}
			hsm := NewHotstuffProtocolManager(app, nil, app.publicKeys[0])
			v := hsm.createView(true, PhasePreCommit, app.leader, app.current, height)
			v.proposedTState = []byte("proposed block")
			v.prepareVoteInfo = votes
			hsm.views[v.hash] = v
			if err := hsm.finishPrepareVotes(v); err != nil {
				t.Fatal(err)
			}
			job := hsm.starkWork
			if job == nil || len(app.broadcasts) != 0 {
				t.Fatal("leader published Decide before proving returned")
			}
			t.Cleanup(job.cancel)
			select {
			case <-proving:
			case <-time.After(time.Second):
				t.Fatal("prover was not called")
			}
			if err := hsm.handleTimerMsg(height - 1); err != nil || len(app.broadcasts) != 0 {
				t.Fatalf("consensus did not remain responsive during proving: %v", err)
			}
			if scenario == "view changes" {
				app.currentN++
				if err := hsm.pollSTARKDecide(height); err != nil || !job.obsolete {
					t.Fatalf("stale prover was not canceled: %v", err)
				}
			} else {
				close(release)
			}
			select {
			case result := <-job.done:
				job.done <- result
			case <-time.After(time.Second):
				t.Fatal("prover did not complete")
			}
			if err := hsm.pollSTARKDecide(height - 1); err != nil || hsm.starkWork != nil {
				t.Fatalf("could not finish proving job: %v", err)
			}
			if scenario == "view changes" {
				if len(app.broadcasts) != 0 {
					t.Fatal("stale proof was broadcast")
				}
				return
			}
			if len(app.broadcasts) != 1 || types.IsSTARKQC(app.broadcasts[0].pqCertificate()) != (scenario == "proof") {
				t.Fatal("leader sent the wrong certificate after proving")
			}
		})
	}
}

func TestArchivedSTARKQCWithWorker(t *testing.T) {
	worker, witnessFile, proofFile := os.Getenv("CPH_STARK_QC_WORKER"), os.Getenv("CPH_STARK_QC_WITNESS"), os.Getenv("CPH_STARK_QC_PROOF")
	if witnessFile == "" {
		t.Skip("requires an archived Cypherium QC witness and STARK proof")
	}
	backend, err := OpenSTARKQCWorker(worker)
	if err != nil {
		t.Fatal(err)
	}
	witness, err := os.ReadFile(witnessFile)
	if err != nil {
		t.Fatal(err)
	}
	var archive struct {
		Digest  string `json:"vote_digest_hex"`
		Signers []struct {
			Key       string `json:"mldsa44_public_key_hex"`
			Signature string `json:"mldsa44_signature_hex"`
		} `json:"signers"`
	}
	if err := json.Unmarshal(witness, &archive); err != nil {
		t.Fatal(err)
	}
	digest, err := hex.DecodeString(archive.Digest)
	if err != nil || len(digest) != common.HashLength {
		t.Fatalf("archived vote digest: %v", err)
	}
	statement := STARKQCStatement{Digest: common.BytesToHash(digest)}
	for _, signer := range archive.Signers {
		key, err := hex.DecodeString(signer.Key)
		if err != nil {
			t.Fatal(err)
		}
		statement.PublicKeys = append(statement.PublicKeys, key)
	}
	proof, err := os.ReadFile(proofFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.Verify(statement, proof); err != nil {
		t.Fatalf("archived QC: %v", err)
	}
	wrong := statement
	wrong.Digest[0] ^= 1
	if err := backend.Verify(wrong, proof); err == nil {
		t.Fatal("accepted the proof for a different signing digest")
	}
	if err := backend.Verify(statement, append(proof, 0)); err == nil {
		t.Fatal("accepted a proof with trailing bytes")
	}
	if os.Getenv("CPH_STARK_QC_REPROVE") != "1" {
		return
	}
	var signatures []byte
	for _, signer := range archive.Signers {
		signature, err := hex.DecodeString(signer.Signature)
		if err != nil {
			t.Fatal(err)
		}
		signatures = append(signatures, signature...)
	}
	// Let the isolated measurement finish even if proving misses the view budget.
	const limit = 5 * time.Minute
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	start := time.Now()
	fresh, err := backend.Prove(ctx, statement, signatures)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("prove %d signatures after %s: %v", len(archive.Signers), elapsed, err)
	}
	if err := backend.Verify(statement, fresh); err != nil {
		t.Fatalf("independent verification of fresh proof: %v", err)
	}
	qc, err := types.EncodeSTARKQC(fresh)
	if err != nil {
		t.Fatal(err)
	}
	const viewBudget = 180 * time.Second
	t.Logf("fresh proof verified: %d signers, %d proof bytes, %d QC bytes, %.3f seconds, within 180 seconds: %t",
		len(archive.Signers), len(fresh), len(qc), elapsed.Seconds(), elapsed <= viewBudget)
}

func TestSTARKDecideKeepsLargeQCAndChecksProof(t *testing.T) {
	const height = 20
	app := &starkTestApplication{
		testApplication: &testApplication{self: "replica", currentN: height, pqFork: 10, pqDefault: 12}, fork: height,
	}
	committee := &PQVoteCommittee{PublicKeys: make(map[string][]byte)}
	for index := 0; index < 3; index++ {
		_, member := newTestKey(t)
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		app.publicKeys = append(app.publicKeys, member)
		committee.PublicKeys[string(member.Serialize())] = key.PublicKey().Bytes()
	}
	app.pqCommittee = committee
	state := []byte("proposed block")
	proof := bytes.Repeat([]byte{0x42}, 267519)
	envelope, err := types.EncodeSTARKQC(proof)
	if err != nil {
		t.Fatal(err)
	}
	mask := []byte{5}
	checks := 0
	app.verify = func(statement STARKQCStatement, received []byte) error {
		checks++
		if statement.Digest != committee.Domain.Digest(height, state) || statement.CommitteeSize != 3 ||
			!bytes.Equal(statement.SignerMask, mask) || len(statement.PublicKeys) != 2 ||
			!bytes.Equal(statement.PublicKeys[0], committee.PublicKeys[string(app.publicKeys[0].Serialize())]) ||
			!bytes.Equal(statement.PublicKeys[1], committee.PublicKeys[string(app.publicKeys[2].Serialize())]) ||
			!bytes.Equal(received, proof) {
			return errors.New("test proof did not match the finalized statement")
		}
		return nil
	}
	hsm := NewHotstuffProtocolManager(app, nil, nil)
	v := hsm.createView(false, PhaseDecide, "leader", []byte("prepare view"), height)
	v.proposedTState = state
	msg := &HotstuffMessage{Code: MsgDecide, Number: height, ViewId: v.hash, Id: "leader",
		PubKey: app.publicKeys[0].Serialize(), DataC: mask, PqQC: &envelope}
	before := *msg
	before.Number--
	if err := hsm.HandleMessage(&before); !errors.Is(err, ErrInvalidPQQC) || checks != 0 {
		t.Fatalf("early certificate: %v, proof checks %d", err, checks)
	}
	wrongRole := *msg
	wrongRole.Code = MsgPrepare
	if err := hsm.HandleMessage(&wrongRole); !errors.Is(err, ErrInvalidPQQC) {
		t.Fatalf("STARK proof in Prepare: %v", err)
	}
	oversized := make([]byte, types.MaxSTARKQCSize+1)
	copy(oversized, envelope)
	bad := *msg
	bad.PqQC = &oversized
	if err := hsm.HandleMessage(&bad); !errors.Is(err, ErrInvalidPQQC) {
		t.Fatalf("oversized STARK proof: %v", err)
	}
	if err := hsm.HandleMessage(msg); !errors.Is(err, ErrMissingView) || len(hsm.unhandledMsg) != 1 || hsm.pendingQCBytes != len(envelope) {
		t.Fatalf("Decide before Prepare: %v, queued messages %d, bytes %d", err, len(hsm.unhandledMsg), hsm.pendingQCBytes)
	}
	for _, queued := range hsm.unhandledMsg {
		if !bytes.Equal(queued.pqCertificate(), envelope) {
			t.Fatal("queued STARK QC was truncated")
		}
	}
	hsm.views[v.hash] = v
	badMask := *msg
	badMask.DataC = []byte{1}
	if err := hsm.HandleMessage(&badMask); !errors.Is(err, ErrInvalidPQQC) || checks != 0 {
		t.Fatalf("subquorum STARK proof: %v, proof checks %d", err, checks)
	}
	altered := bytes.Clone(envelope)
	altered[len(altered)-1] ^= 1
	bad.PqQC = &altered
	if err := hsm.HandleMessage(&bad); !errors.Is(err, ErrInvalidPQQC) || app.onViewDoneCalls != 0 {
		t.Fatalf("invalid STARK proof: %v, finalizations %d", err, app.onViewDoneCalls)
	}
	if err := hsm.RetryPending(height); err != nil || checks != 2 || app.onViewDoneCalls != 1 || hsm.pendingQCBytes != 0 ||
		app.finalized == nil || !bytes.Equal(app.finalized.PqQC, envelope) {
		t.Fatalf("valid queued STARK QC: retry %v, proof checks %d, finalizations %d, queued bytes %d", err, checks, app.onViewDoneCalls, hsm.pendingQCBytes)
	}
}

func (a *testApplication) Self() string { return a.self }

func (a *testApplication) Write(id string, msg *HotstuffMessage) error {
	a.writeIDs = append(a.writeIDs, id)
	a.writes = append(a.writes, cloneHotstuffMessage(msg))
	index := len(a.writes) - 1
	if index < len(a.writeResult) {
		return a.writeResult[index]
	}
	return a.writeErr
}

func (a *testApplication) Broadcast(msg *HotstuffMessage) []error {
	a.broadcasts = append(a.broadcasts, cloneHotstuffMessage(msg))
	index := len(a.broadcasts) - 1
	if index < len(a.broadcastResult) {
		return a.broadcastResult[index]
	}
	return nil
}

func (a *testApplication) GetPublicKey() []*bls.PublicKey { return a.publicKeys }

func (a *testApplication) PQVoteCommittee(_ []byte, _ uint64) *PQVoteCommittee {
	return a.pqCommittee
}

func (a *testApplication) IsPQConsensus(height uint64) bool {
	return a.pqFork != 0 && height >= a.pqFork
}

func (a *testApplication) IsPQDefault(height uint64) bool {
	return a.pqDefault != 0 && height >= a.pqDefault
}

func (a *testApplication) ReplicaID(publicKey *bls.PublicKey) string {
	for index, member := range a.publicKeys {
		if member != nil && member.IsEqual(publicKey) {
			if index < len(a.memberIDs) {
				return a.memberIDs[index]
			}
			return "replica"
		}
	}
	return ""
}

func (a *testApplication) OnNewView([]byte, [][]byte) error {
	a.onNewViewCalls++
	return a.onNewViewErr
}

func (a *testApplication) OnPropose(_ []byte, _ []byte, prepareView []byte) error {
	a.onProposeCalls++
	a.onProposeView = append(a.onProposeView[:0], prepareView...)
	return a.onProposeErr
}

func (a *testApplication) OnViewDone(state *SignedState) error {
	a.onViewDoneCalls++
	a.finalized = state
	return a.onViewDoneErr
}

func (a *testApplication) CheckView([]byte) error {
	a.checkViewCalls++
	return a.checkErr
}

func (a *testApplication) Propose() (error, []byte, []byte, []byte) {
	a.proposeCalls++
	return nil, a.proposeK, a.proposeT, a.extra
}

func (a *testApplication) CurrentState() ([]byte, string, uint64) {
	return a.current, a.leader, a.currentN + 1
}

func (a *testApplication) CurrentN() uint64 { return a.currentN }
func (a *testApplication) GetExtra() []byte { return a.extra }

func newTestKey(t *testing.T) (*bls.SecretKey, *bls.PublicKey) {
	t.Helper()
	secret := new(bls.SecretKey)
	secret.SetByCSPRNG()
	return secret, secret.GetPublicKey()
}

func signedHash(t *testing.T, secret *bls.SecretKey, data []byte) bls.Sign {
	t.Helper()
	serialized := secret.SignHash(crypto.Keccak256(data)).Serialize()
	var sign bls.Sign
	if err := sign.Deserialize(serialized); err != nil {
		t.Fatal(err)
	}
	return sign
}

func TestPreparePassesOnlyAuthenticatedViewToApplication(t *testing.T) {
	secret, public := newTestKey(t)
	app := &testApplication{
		self:       "replica",
		currentN:   4,
		publicKeys: []*bls.PublicKey{public},
	}
	hsm := NewHotstuffProtocolManager(app, secret, public)
	prepareView := []byte("authenticated prepare view")
	viewID := crypto.Keccak256Hash([]byte("leader"), prepareView)
	prepare := &HotstuffMessage{
		Code: MsgPrepare, Number: 5, ViewId: viewID, Id: "leader",
		PubKey: public.Serialize(), DataB: []byte("tx proposal"), DataD: []byte{1}, DataE: prepareView,
	}

	prepare.DataC = secret.SignHash(crypto.Keccak256([]byte("different view"))).Serialize()
	if err := hsm.HandleMessage(prepare); !errors.Is(err, ErrInvalidHighQC) {
		t.Fatalf("Prepare with unauthenticated view error = %v, want %v", err, ErrInvalidHighQC)
	}
	if app.onProposeCalls != 0 {
		t.Fatalf("OnPropose called before view authentication: calls = %d", app.onProposeCalls)
	}

	prepare.DataC = secret.SignHash(crypto.Keccak256(prepareView)).Serialize()
	if err := hsm.HandleMessage(prepare); err != nil {
		t.Fatalf("Prepare with authenticated view error: %v", err)
	}
	if app.onProposeCalls != 1 {
		t.Fatalf("OnPropose calls = %d, want 1", app.onProposeCalls)
	}
	if !bytes.Equal(app.onProposeView, prepareView) {
		t.Fatalf("OnPropose view = %x, want authenticated DataE %x", app.onProposeView, prepareView)
	}
}

func TestDecideApplicationFailureRemainsRetryable(t *testing.T) {
	applyErr := errors.New("application is stopped")
	app := &testApplication{self: "replica", currentN: 9, onViewDoneErr: applyErr}
	hsm := NewHotstuffProtocolManager(app, nil, nil)
	v := hsm.createView(false, PhaseDecide, "leader", []byte("view-9"), 10)
	hsm.views[v.hash] = v
	decide := &HotstuffMessage{Code: MsgDecide, Number: 10, ViewId: v.hash, Id: "leader"}

	if err := hsm.HandleMessage(decide); !errors.Is(err, applyErr) {
		t.Fatalf("HandleMessage error = %v, want %v", err, applyErr)
	}
	if v.phaseAsReplica != PhaseDecide {
		t.Fatalf("phase = %s, want PhaseDecide", readablePhase(v.phaseAsReplica))
	}
	if len(hsm.unhandledMsg) != 1 {
		t.Fatalf("pending messages = %d, want 1", len(hsm.unhandledMsg))
	}
	if err := hsm.HandleMessage(&HotstuffMessage{Code: MsgTimer, Number: 9}); err != nil {
		t.Fatalf("timer error: %v", err)
	}
	if app.onViewDoneCalls != 1 {
		t.Fatalf("timer retried pending Decide: OnViewDone calls = %d, want 1", app.onViewDoneCalls)
	}
	if err := hsm.HandleMessage(decide); !errors.Is(err, applyErr) {
		t.Fatalf("repeated Decide error = %v, want %v", err, applyErr)
	}
	if v.phaseAsReplica != PhaseDecide || len(hsm.unhandledMsg) != 1 {
		t.Fatalf("repeated Decide changed phase or duplicated pending message")
	}

	app.onViewDoneErr = nil
	if err := hsm.RetryPending(9); err != nil {
		t.Fatalf("RetryPending error: %v", err)
	}
	if v.phaseAsReplica != PhaseFinal {
		t.Fatalf("phase = %s, want PhaseFinal", readablePhase(v.phaseAsReplica))
	}
	if len(hsm.unhandledMsg) != 0 {
		t.Fatalf("pending messages = %d, want 0", len(hsm.unhandledMsg))
	}
	if app.onViewDoneCalls != 3 {
		t.Fatalf("OnViewDone calls = %d, want 3", app.onViewDoneCalls)
	}
}

func TestRetryPendingProcessesPrepareBeforeOutOfOrderDecide(t *testing.T) {
	secret, public := newTestKey(t)
	app := &testApplication{
		self:       "replica",
		currentN:   9,
		publicKeys: []*bls.PublicKey{public},
		checkErr:   ErrFutureState,
	}
	hsm := NewHotstuffProtocolManager(app, secret, public)
	currentState := []byte("view-9")
	viewID := crypto.Keccak256Hash([]byte("leader"), currentState)
	highSign := secret.SignHash(crypto.Keccak256(currentState)).Serialize()
	prepare := &HotstuffMessage{
		Code: MsgPrepare, Number: 10, ViewId: viewID, Id: "leader",
		PubKey: public.Serialize(), DataB: []byte("tx proposal"),
		DataC: highSign, DataD: []byte{1}, DataE: currentState,
	}
	decide := &HotstuffMessage{
		Code: MsgDecide, Number: 10, ViewId: viewID, Id: "leader", PubKey: public.Serialize(),
		DataB: secret.SignHash(crypto.Keccak256(prepare.DataB)).Serialize(), DataC: []byte{1},
	}

	if err := hsm.HandleMessage(decide); !errors.Is(err, ErrMissingView) {
		t.Fatalf("Decide error = %v, want ErrMissingView", err)
	}
	if err := hsm.HandleMessage(prepare); !errors.Is(err, ErrFutureState) {
		t.Fatalf("Prepare error = %v, want ErrFutureState", err)
	}
	if len(hsm.unhandledMsg) != 2 {
		t.Fatalf("pending messages = %d, want 2", len(hsm.unhandledMsg))
	}

	app.checkErr = nil
	if err := hsm.RetryPending(9); err != nil {
		t.Fatalf("RetryPending error: %v", err)
	}
	v := hsm.views[viewID]
	if v == nil || v.phaseAsReplica != PhaseFinal {
		t.Fatalf("view phase = %v, want PhaseFinal", v)
	}
	if len(app.writes) != 1 || app.writes[0].Code != MsgVotePrepare {
		t.Fatalf("writes = %#v, want one VotePrepare", app.writes)
	}
	if app.onViewDoneCalls != 1 {
		t.Fatalf("OnViewDone calls = %d, want 1", app.onViewDoneCalls)
	}
	if len(hsm.unhandledMsg) != 0 {
		t.Fatalf("pending messages = %d, want 0", len(hsm.unhandledMsg))
	}
}

func TestPrepareRetriesUnknownAncestorAndVoteSendFailure(t *testing.T) {
	secret, public := newTestKey(t)
	syncErr := consensus.ErrUnknownAncestor
	sendErr := errors.New("send failed")
	app := &testApplication{
		self:         "replica",
		currentN:     4,
		publicKeys:   []*bls.PublicKey{public},
		onProposeErr: syncErr,
	}
	hsm := NewHotstuffProtocolManager(app, secret, public)
	currentState := []byte("view-4")
	viewID := crypto.Keccak256Hash([]byte("leader"), currentState)
	prepare := &HotstuffMessage{
		Code: MsgPrepare, Number: 5, ViewId: viewID, Id: "leader",
		PubKey: public.Serialize(), DataA: []byte("key proposal"),
		DataC: secret.SignHash(crypto.Keccak256(currentState)).Serialize(),
		DataD: []byte{1}, DataE: currentState,
	}

	if err := hsm.HandleMessage(prepare); !errors.Is(err, syncErr) {
		t.Fatalf("Prepare error = %v, want %v", err, syncErr)
	}
	v := hsm.views[viewID]
	if v == nil || v.phaseAsReplica != PhasePrepare {
		t.Fatalf("view phase after unknown ancestor = %v, want PhasePrepare", v)
	}

	app.onProposeErr = nil
	app.writeErr = sendErr
	if err := hsm.RetryPending(4); !errors.Is(err, sendErr) {
		t.Fatalf("RetryPending error = %v, want %v", err, sendErr)
	}
	if v.phaseAsReplica != PhasePrepare {
		t.Fatalf("phase after failed VotePrepare = %s, want PhasePrepare", readablePhase(v.phaseAsReplica))
	}

	app.writeErr = nil
	hsm.lastPendingRetry = time.Now().Add(-pendingRetryInterval)
	if err := hsm.HandleMessage(&HotstuffMessage{Code: MsgTimer, Number: 4}); err != nil {
		t.Fatalf("timer retry error: %v", err)
	}
	if v.phaseAsReplica != PhaseDecide {
		t.Fatalf("phase = %s, want PhaseDecide", readablePhase(v.phaseAsReplica))
	}
	if len(hsm.unhandledMsg) != 0 {
		t.Fatalf("pending messages = %d, want 0", len(hsm.unhandledMsg))
	}
}

func TestFutureNewViewIsRetriedAfterCatchUp(t *testing.T) {
	secret, public := newTestKey(t)
	currentState := []byte("view-12")
	app := &testApplication{
		self:            "leader",
		currentN:        11,
		current:         currentState,
		leader:          "leader",
		publicKeys:      []*bls.PublicKey{public},
		checkErr:        ErrFutureState,
		proposeT:        []byte("block-12"),
		broadcastResult: [][]error{{nil}},
	}
	hsm := NewHotstuffProtocolManager(app, secret, public)
	viewID := crypto.Keccak256Hash([]byte(app.self), currentState)
	msg := &HotstuffMessage{
		Code: MsgNewView, Number: 12, ViewId: viewID, Id: "replica",
		PubKey: public.Serialize(), DataA: currentState,
		DataB: secret.SignHash(crypto.Keccak256(currentState)).Serialize(),
	}

	if err := hsm.HandleMessage(msg); !errors.Is(err, ErrFutureState) {
		t.Fatalf("NewView error = %v, want ErrFutureState", err)
	}
	if len(hsm.views) != 0 {
		t.Fatalf("views created before catch-up = %d, want 0", len(hsm.views))
	}

	app.checkErr = nil
	if err := hsm.RetryPending(11); err != nil {
		t.Fatalf("RetryPending error: %v", err)
	}
	v := hsm.views[viewID]
	if v == nil || v.phaseAsLeader != PhasePreCommit {
		t.Fatalf("leader view = %v, want PhasePreCommit", v)
	}
	if app.onNewViewCalls != 1 || app.proposeCalls != 1 {
		t.Fatalf("OnNewView/Propose calls = %d/%d, want 1/1", app.onNewViewCalls, app.proposeCalls)
	}
	if len(app.broadcasts) != 1 || app.broadcasts[0].Code != MsgPrepare {
		t.Fatalf("broadcasts = %#v, want one Prepare", app.broadcasts)
	}
}

func finalizedRecoveryFixture(t *testing.T, app *testApplication, hsm *HotstuffProtocolManager, secret *bls.SecretKey, public *bls.PublicKey, state []byte, number uint64) (*View, *HotstuffMessage) {
	t.Helper()
	app.memberIDs = []string{"late-replica"}
	v := hsm.createView(true, PhaseFinal, app.self, state, number)
	v.leaderMsg[MsgPrepare] = &HotstuffMessage{
		Code: MsgPrepare, Number: v.number, ViewId: v.hash, Id: app.self,
		DataB: []byte("decided block"), DataE: state,
	}
	decide := &HotstuffMessage{Code: MsgDecide, Number: v.number, ViewId: v.hash, Id: app.self}
	v.leaderMsg[MsgDecide] = decide
	hsm.views[v.hash] = v
	if !hsm.cacheFinalizedView(v, decide) {
		t.Fatal("failed to cache finalized test view")
	}
	late := &HotstuffMessage{
		Code: MsgNewView, Number: v.number, ViewId: v.hash, Id: "late-replica",
		PubKey: public.Serialize(), DataA: state,
		DataB: secret.SignHash(crypto.Keccak256(state)).Serialize(),
	}
	return v, late
}

func TestOldStateNewViewReplaysFinalizedCacheAfterViewLock(t *testing.T) {
	secret, public := newTestKey(t)
	app := &testApplication{
		self: "leader", currentN: 43, publicKeys: []*bls.PublicKey{public}, checkErr: ErrOldState,
	}
	hsm := NewHotstuffProtocolManager(app, secret, public)
	v, late := finalizedRecoveryFixture(t, app, hsm, secret, public, []byte("view-41"), 42)
	next := hsm.createView(true, PhasePrepare, app.self, []byte("view-42"), 43)
	hsm.views[next.hash] = next
	hsm.lockView(next)
	if hsm.views[v.hash] != nil {
		t.Fatal("finalized protocol view survived lock; test did not exercise independent cache")
	}

	if err := hsm.HandleMessage(late); err != nil {
		t.Fatalf("late NewView error: %v", err)
	}
	if app.checkViewCalls != 0 {
		t.Fatalf("CheckView calls = %d, want recovery before OldState check", app.checkViewCalls)
	}
	if len(app.writes) != 2 || app.writes[0].Code != MsgPrepare || app.writes[1].Code != MsgDecide {
		t.Fatalf("writes = %#v, want cached Prepare followed by Decide", app.writes)
	}
	if app.writeIDs[0] != late.Id || app.writeIDs[1] != late.Id {
		t.Fatalf("write destinations = %v, want authenticated %q", app.writeIDs, late.Id)
	}
	if v.phaseAsLeader != PhaseFinal || app.onNewViewCalls != 0 || app.proposeCalls != 0 {
		t.Fatal("recovery mutated consensus phase or invoked proposal callbacks")
	}
}

func TestOldStateRecoveryRejectsUnauthenticatedOrSpoofedNewView(t *testing.T) {
	for _, test := range []struct {
		name      string
		mutate    func(*HotstuffMessage)
		wantError error
	}{
		{
			name: "invalid signature",
			mutate: func(msg *HotstuffMessage) {
				msg.DataB = []byte("not-a-signature")
			},
			wantError: ErrInvalidVoteInfoMessage,
		},
		{
			name: "spoofed destination",
			mutate: func(msg *HotstuffMessage) {
				msg.Id = "another-replica"
			},
			wantError: ErrInvalidReplica,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			secret, public := newTestKey(t)
			app := &testApplication{
				self: "leader", currentN: 43, publicKeys: []*bls.PublicKey{public}, checkErr: ErrOldState,
			}
			hsm := NewHotstuffProtocolManager(app, secret, public)
			_, late := finalizedRecoveryFixture(t, app, hsm, secret, public, []byte("view-41"), 42)
			test.mutate(late)

			if err := hsm.HandleMessage(late); !errors.Is(err, test.wantError) {
				t.Fatalf("NewView error = %v, want %v", err, test.wantError)
			}
			if len(app.writes) != 0 {
				t.Fatalf("invalid recovery wrote %d messages", len(app.writes))
			}
			if app.checkViewCalls != 0 {
				t.Fatalf("CheckView calls = %d, want authentication failure first", app.checkViewCalls)
			}
		})
	}
}

func TestOldStatePrepareOnlyViewIsNotRecovered(t *testing.T) {
	secret, public := newTestKey(t)
	app := &testApplication{
		self: "leader", currentN: 43, publicKeys: []*bls.PublicKey{public}, memberIDs: []string{"late-replica"}, checkErr: ErrOldState,
	}
	hsm := NewHotstuffProtocolManager(app, secret, public)
	state := []byte("view-41")
	v := hsm.createView(true, PhasePreCommit, app.self, state, 42)
	v.leaderMsg[MsgPrepare] = &HotstuffMessage{Code: MsgPrepare, Number: v.number, ViewId: v.hash, Id: app.self}
	hsm.views[v.hash] = v
	late := &HotstuffMessage{
		Code: MsgNewView, Number: v.number, ViewId: v.hash, Id: "late-replica",
		PubKey: public.Serialize(), DataA: state, DataB: secret.SignHash(crypto.Keccak256(state)).Serialize(),
	}

	if err := hsm.HandleMessage(late); !errors.Is(err, ErrOldState) {
		t.Fatalf("Prepare-only NewView error = %v, want ErrOldState", err)
	}
	if len(app.writes) != 0 {
		t.Fatalf("Prepare-only view wrote %d messages", len(app.writes))
	}
}

func TestFinalizedRecoverySendFailuresRemainPending(t *testing.T) {
	for _, test := range []struct {
		name        string
		writeResult []error
	}{
		{name: "Prepare send", writeResult: []error{errors.New("prepare send failed"), nil, nil}},
		{name: "Decide send", writeResult: []error{nil, errors.New("decide send failed"), nil, nil}},
	} {
		t.Run(test.name, func(t *testing.T) {
			secret, public := newTestKey(t)
			app := &testApplication{
				self: "leader", currentN: 43, publicKeys: []*bls.PublicKey{public},
				checkErr: ErrOldState, writeResult: test.writeResult,
			}
			hsm := NewHotstuffProtocolManager(app, secret, public)
			_, late := finalizedRecoveryFixture(t, app, hsm, secret, public, []byte("view-41"), 42)

			if err := hsm.HandleMessage(late); err == nil {
				t.Fatal("initial recovery unexpectedly succeeded")
			}
			if len(hsm.unhandledMsg) != 1 {
				t.Fatalf("pending messages = %d, want 1", len(hsm.unhandledMsg))
			}
			if err := hsm.RetryPending(app.currentN); err != nil {
				t.Fatalf("recovery retry error: %v", err)
			}
			if len(hsm.unhandledMsg) != 0 {
				t.Fatalf("pending messages after retry = %d, want 0", len(hsm.unhandledMsg))
			}
			last := app.writes[len(app.writes)-2:]
			if last[0].Code != MsgPrepare || last[1].Code != MsgDecide {
				t.Fatalf("retry writes = %#v, want Prepare then Decide", last)
			}
		})
	}
}

func TestFinalizedRecoveryCacheUsesSnapshotAndIsBounded(t *testing.T) {
	secret, public := newTestKey(t)
	app := &testApplication{self: "leader", currentN: 50, publicKeys: []*bls.PublicKey{public}, memberIDs: []string{"late-replica"}, checkErr: ErrOldState}
	hsm := NewHotstuffProtocolManager(app, secret, public)
	var firstID common.Hash
	for i := 0; i < maxFinalizedRecoveryViews+1; i++ {
		state := []byte{byte(i + 1)}
		v, _ := finalizedRecoveryFixture(t, app, hsm, secret, public, state, 50)
		if i == 0 {
			copy(firstID[:], v.hash[:])
		}
	}
	if len(hsm.finalizedViews) != maxFinalizedRecoveryViews {
		t.Fatalf("finalized cache size = %d, want %d", len(hsm.finalizedViews), maxFinalizedRecoveryViews)
	}
	if hsm.finalizedViews[firstID] != nil {
		t.Fatal("oldest finalized cache entry was not evicted")
	}

	state := []byte("committee snapshot")
	_, late := finalizedRecoveryFixture(t, app, hsm, secret, public, state, 50)
	_, replacement := newTestKey(t)
	app.publicKeys = []*bls.PublicKey{replacement}
	app.memberIDs = []string{"replacement"}
	if err := hsm.HandleMessage(late); err != nil {
		t.Fatalf("recovery with original committee snapshot failed: %v", err)
	}
	hsm.pruneFinalizedViews(50 + finalizedRecoveryNumberWindow + 1)
	if len(hsm.finalizedViews) != 0 {
		t.Fatalf("height-pruned cache size = %d, want 0", len(hsm.finalizedViews))
	}
}

func TestPrepareBroadcastRetriesStagedProposal(t *testing.T) {
	secret, public := newTestKey(t)
	sendErr := errors.New("broadcast failed")
	app := &testApplication{
		self:            "leader",
		currentN:        20,
		publicKeys:      []*bls.PublicKey{public},
		memberIDs:       []string{"leader"},
		proposeT:        []byte("block-21"),
		broadcastResult: [][]error{{sendErr}, {nil}},
	}
	hsm := NewHotstuffProtocolManager(app, secret, public)
	v := hsm.createView(true, PhaseTryPropose, app.self, []byte("view-20"), 21)
	v.highVoteInfo = []*VoteInfo{{
		Index: 0, PubKey: public, KSign: signedHash(t, secret, v.currentState), ValidKSign: true,
	}}
	hsm.views[v.hash] = v
	hsm.leaderView = v

	if err := hsm.HandleMessage(&HotstuffMessage{Code: MsgTryPropose, Number: 21}); !errors.Is(err, sendErr) {
		t.Fatalf("TryPropose error = %v, want %v", err, sendErr)
	}
	if v.phaseAsLeader != PhaseTryPropose {
		t.Fatalf("phase = %s, want PhaseTryPropose", readablePhase(v.phaseAsLeader))
	}
	staged := v.leaderMsg[MsgPrepare]
	if staged == nil {
		t.Fatal("Prepare was not staged")
	}
	if len(staged.LeaderSig) == 0 {
		t.Fatal("staged Prepare has no leader signature")
	}
	if err := hsm.verifyPrepareLeader(staged); err != nil {
		t.Fatalf("staged Prepare leader signature: %v", err)
	}

	hsm.lastPendingRetry = time.Now().Add(-pendingRetryInterval)
	if err := hsm.HandleMessage(&HotstuffMessage{Code: MsgTimer, Number: 20}); err != nil {
		t.Fatalf("timer retry error: %v", err)
	}
	if v.phaseAsLeader != PhasePreCommit {
		t.Fatalf("phase = %s, want PhasePreCommit", readablePhase(v.phaseAsLeader))
	}
	if app.proposeCalls != 1 {
		t.Fatalf("Propose calls = %d, want 1", app.proposeCalls)
	}
	if len(app.broadcasts) != 2 || app.broadcasts[1].DataB == nil ||
		app.broadcasts[0].ViewId != app.broadcasts[1].ViewId ||
		!bytes.Equal(app.broadcasts[0].LeaderSig, app.broadcasts[1].LeaderSig) {
		t.Fatalf("Prepare retry did not reuse staged proposal: %#v", app.broadcasts)
	}
}

func TestPrepareLeaderAuthentication(t *testing.T) {
	leaderSecret, leaderPublic := newTestKey(t)
	_, otherPublic := newTestKey(t)
	app := &testApplication{publicKeys: []*bls.PublicKey{leaderPublic}, memberIDs: []string{"leader"}}
	hsm := NewHotstuffProtocolManager(app, leaderSecret, leaderPublic)
	prepare := hsm.newMsg(MsgPrepare, 42, common.Hash{1}, nil, []byte("proposal"), nil)
	prepare.Id = "leader"
	prepare.DataE = []byte("view")
	prepare.LeaderSig = append([]byte{prepareSignatureV1}, leaderSecret.SignHash(prepareDigest(prepare)).Serialize()...)

	originalStrict := StrictPrepare.Swap(true)
	t.Cleanup(func() { StrictPrepare.Store(originalStrict) })
	if err := hsm.verifyPrepareLeader(prepare); err != nil {
		t.Fatalf("signed Prepare: %v", err)
	}

	cases := []struct {
		name   string
		change func(*HotstuffMessage)
		want   error
	}{
		{"missing signature", func(m *HotstuffMessage) { m.LeaderSig = nil }, ErrPrepareUnsigned},
		{"missing signature payload", func(m *HotstuffMessage) { m.LeaderSig = []byte{prepareSignatureV1} }, ErrPrepareBadLeader},
		{"unsupported version", func(m *HotstuffMessage) { m.LeaderSig[0]++ }, ErrPrepareBadLeader},
		{"unregistered key", func(m *HotstuffMessage) { m.PubKey = otherPublic.Serialize() }, ErrPrepareBadLeader},
		{"wrong sender identity", func(m *HotstuffMessage) { m.Id = "other" }, ErrPrepareBadLeader},
		{"different proposal", func(m *HotstuffMessage) { m.DataB = []byte("different") }, ErrPrepareBadLeader},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg := cloneHotstuffMessage(prepare)
			tc.change(msg)
			if err := hsm.verifyPrepareLeader(msg); !errors.Is(err, tc.want) {
				t.Fatalf("verifyPrepareLeader = %v, want %v", err, tc.want)
			}
		})
	}

	StrictPrepare.Store(false)
	unsigned := cloneHotstuffMessage(prepare)
	unsigned.LeaderSig = nil
	if err := hsm.verifyPrepareLeader(unsigned); err != nil {
		t.Fatalf("legacy Prepare in permissive mode: %v", err)
	}
	originalCheck := CheckLeader.Swap(true)
	t.Cleanup(func() { CheckLeader.Store(originalCheck) })
	app.leader = "expected leader"
	if err := hsm.verifyPrepareLeader(prepare); !errors.Is(err, ErrPrepareBadLeader) {
		t.Fatalf("unexpected local leader: %v", err)
	}
	app.leader = "leader"
	if err := hsm.verifyPrepareLeader(prepare); err != nil {
		t.Fatalf("expected local leader: %v", err)
	}
}

func TestPrepareLeaderSignatureProtobufCompatibility(t *testing.T) {
	type legacy struct {
		Code       uint32
		Number     uint64
		ViewId     common.Hash
		Id         string
		PubKey     []byte
		DataA      []byte
		DataB      []byte
		DataC      []byte
		DataD      []byte
		DataE      []byte
		DataF      []byte
		ReceivedAt time.Time
	}
	old := legacy{
		Code: MsgPrepare, Number: 9, ViewId: common.Hash{5}, Id: "leader",
		PubKey: []byte{1}, DataA: []byte{2}, DataB: []byte{3}, DataC: []byte{4},
		DataD: []byte{5}, DataE: []byte{6}, DataF: []byte{7},
		ReceivedAt: time.Unix(42, 0).UTC(),
	}
	encoded, err := protobuf.Encode(&old)
	if err != nil {
		t.Fatal(err)
	}
	var current HotstuffMessage
	if err := protobuf.Decode(encoded, &current); err != nil {
		t.Fatal(err)
	}
	if len(current.LeaderSig) != 0 {
		t.Fatal("legacy Prepare decoded with a leader signature")
	}
	current.LeaderSig = []byte{prepareSignatureV1, 25}
	encoded, err = protobuf.Encode(&current)
	if err != nil {
		t.Fatal(err)
	}
	var decodedLegacy legacy
	if err := protobuf.Decode(encoded, &decodedLegacy); err != nil {
		t.Fatal(err)
	}
	decodedLegacy.ReceivedAt = decodedLegacy.ReceivedAt.UTC()
	if !reflect.DeepEqual(decodedLegacy, old) {
		t.Fatalf("legacy protobuf decoded as %+v, want %+v", decodedLegacy, old)
	}
	var decodedCurrent HotstuffMessage
	if err := protobuf.Decode(encoded, &decodedCurrent); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decodedCurrent.LeaderSig, current.LeaderSig) {
		t.Fatalf("leader signature = %x, want %x", decodedCurrent.LeaderSig, current.LeaderSig)
	}
}

func TestPendingMessageKeyIncludesLeaderSignature(t *testing.T) {
	original := &HotstuffMessage{Code: MsgPrepare, LeaderSig: []byte{prepareSignatureV1, 8}}
	before, err := pendingMessageKey(original)
	if err != nil {
		t.Fatal(err)
	}
	copied := cloneHotstuffMessage(original)
	copied.LeaderSig[1]++
	after, err := pendingMessageKey(copied)
	if err != nil {
		t.Fatal(err)
	}
	if original.LeaderSig[1] != 8 || before == after {
		t.Fatal("signature copy or pending message identity lost the leader signature")
	}
}

func TestPQVoteProtobufBackwardCompatibility(t *testing.T) {
	type legacy struct {
		Code       uint32
		Number     uint64
		ViewId     common.Hash
		Id         string
		PubKey     []byte
		DataA      []byte
		DataB      []byte
		DataC      []byte
		DataD      []byte
		DataE      []byte
		DataF      []byte
		ReceivedAt time.Time
		LeaderSig  []byte
	}
	old := legacy{
		Code: MsgVotePrepare, Number: 10, ViewId: common.Hash{1}, Id: "replica",
		PubKey: []byte{2}, DataB: []byte{3}, DataC: []byte{4}, ReceivedAt: time.Unix(42, 0).UTC(),
	}
	encodedOld, err := protobuf.Encode(&old)
	if err != nil {
		t.Fatal(err)
	}
	var current HotstuffMessage
	if err := protobuf.Decode(encodedOld, &current); err != nil || current.PqVote != nil {
		t.Fatalf("legacy vote gained a PQ field: %v", err)
	}
	nilVote, err := protobuf.Encode(&current)
	if err != nil || !bytes.Equal(encodedOld, nilVote) {
		t.Fatalf("nil PQ field changed the wire encoding: %v", err)
	}
	current.PqVote = &PqVote{
		Ver: pqVoteVersion, Param: pqVoteMLDSA44,
		TSig: bytes.Repeat([]byte{7}, mldsa.MLDSA44SignatureSize),
	}
	encodedNew, err := protobuf.Encode(&current)
	if err != nil {
		t.Fatal(err)
	}
	var baseline, decodedOld legacy
	if err := protobuf.Decode(encodedOld, &baseline); err != nil {
		t.Fatal(err)
	}
	if err := protobuf.Decode(encodedNew, &decodedOld); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(baseline, decodedOld) {
		t.Fatal("reading field 14 in a legacy decoder changed the legacy fields")
	}
	var decodedField struct {
		Vote *PqVote `protobuf:"14"`
	}
	if err := protobuf.Decode(encodedNew, &decodedField); err != nil {
		t.Fatal(err)
	}
	got, want := decodedField.Vote, current.PqVote
	if got == nil || got.Ver != want.Ver || got.Param != want.Param || !bytes.Equal(got.KSig, want.KSig) || !bytes.Equal(got.TSig, want.TSig) {
		t.Fatal("could not round-trip the PQ vote in field 14")
	}
}

func TestPendingPQVoteCopyAndKey(t *testing.T) {
	original := &HotstuffMessage{Code: MsgVotePrepare, PqVote: &PqVote{Ver: 1, Param: 2, KSig: []byte{1}, TSig: []byte{2}}}
	before, err := pendingMessageKey(original)
	if err != nil {
		t.Fatal(err)
	}
	copied := cloneHotstuffMessage(original)
	copied.PqVote.TSig[0]++
	after, err := pendingMessageKey(copied)
	if err != nil {
		t.Fatal(err)
	}
	if original.PqVote.TSig[0] != 2 || before == after {
		t.Fatal("copy or queue identity lost the PQ vote")
	}
	copied.PqVote.TSig = make([]byte, mldsa.MLDSA44SignatureSize+1)
	if cloneHotstuffMessage(copied).PqVote != nil {
		t.Fatal("pending message retained an oversized PQ signature")
	}
}

func TestPrepareEmitsRegisteredPQVote(t *testing.T) {
	blsKey, blsPublic := newTestKey(t)
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	state := []byte("authenticated view")
	height := uint64(12)
	chainID := big.NewInt(16166)
	genesis, keyBlock := common.Hash{1}, common.Hash{2}
	domain := NewPQVoteDomain(genesis, chainID, keyBlock)
	binding := &PQVoteCommittee{Domain: domain, PublicKeys: map[string][]byte{string(blsPublic.Serialize()): key.PublicKey().Bytes()}}
	app := &testApplication{self: "replica", publicKeys: []*bls.PublicKey{blsPublic}, pqCommittee: binding}
	hsm := NewHotstuffProtocolManager(app, blsKey, blsPublic)
	hsm.SetPQSigningKey(key)
	viewID := crypto.Keccak256Hash([]byte("leader"), state)
	prepare := &HotstuffMessage{
		Code: MsgPrepare, Number: height, ViewId: viewID, Id: "leader",
		PubKey: blsPublic.Serialize(), DataA: []byte("key state"), DataB: []byte("transaction state"),
		DataC: blsKey.SignHash(crypto.Keccak256(state)).Serialize(), DataD: []byte{1}, DataE: state,
	}
	if err := hsm.HandleMessage(prepare); err != nil {
		t.Fatal(err)
	}
	if len(app.writes) != 1 || app.writes[0].PqVote == nil {
		t.Fatalf("registered validator emitted no PQ vote")
	}
	vote := app.writes[0].PqVote
	view := hsm.views[viewID]
	if !verifyPQVote(view, vote, binding, blsPublic.Serialize()) {
		t.Fatal("registered PQ vote did not verify")
	}
	digest := domain.Digest(height, prepare.DataB)
	if mldsa.Verify(key.PublicKey(), digest[:], vote.TSig, &mldsa.Options{Context: PQVoteKContext}) == nil {
		t.Fatal("transaction-state vote verified under the key-state context")
	}
	for _, other := range []PQVoteDomain{
		NewPQVoteDomain(common.Hash{9}, chainID, keyBlock),
		NewPQVoteDomain(genesis, big.NewInt(16167), keyBlock),
		NewPQVoteDomain(genesis, chainID, common.Hash{9}),
	} {
		if verifyPQVote(view, vote, &PQVoteCommittee{Domain: other, PublicKeys: binding.PublicKeys}, blsPublic.Serialize()) {
			t.Fatal("PQ vote verified for a different chain or signing committee")
		}
	}
	if verifyPQVote(view, vote, binding, []byte("different BLS identity")) {
		t.Fatal("PQ vote verified for a different BLS identity")
	}
	otherView := *view
	otherView.number++
	if verifyPQVote(&otherView, vote, binding, blsPublic.Serialize()) {
		t.Fatal("PQ vote verified at a different transaction height")
	}
	otherView = *view
	otherView.proposedTState = []byte("different transaction state")
	if verifyPQVote(&otherView, vote, binding, blsPublic.Serialize()) {
		t.Fatal("PQ vote verified for different proposal bytes")
	}
	app.pqCommittee = &PQVoteCommittee{Domain: domain}
	otherView.pqCommittee = nil
	if hsm.signPQVote(&otherView, blsPublic.Serialize()) != nil {
		t.Fatal("validator signed a PQ vote before its key was registered")
	}
}

func TestAggregateQCCollectsPQVotesInSignerOrder(t *testing.T) {
	const members = 5
	blsKeys := make([]*bls.SecretKey, members)
	pqKeys := make([]*mldsa.PrivateKey, members)
	binding := &PQVoteCommittee{
		Domain:     NewPQVoteDomain(common.Hash{1}, big.NewInt(16166), common.Hash{2}),
		PublicKeys: make(map[string][]byte),
	}
	app := &testApplication{self: "leader", pqCommittee: binding}
	for i := 0; i < members; i++ {
		secret, member := newTestKey(t)
		app.publicKeys = append(app.publicKeys, member)
		blsKeys[i] = secret
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		pqKeys[i] = key
		binding.PublicKeys[string(member.Serialize())] = key.PublicKey().Bytes()
	}
	hsm := NewHotstuffProtocolManager(app, nil, nil)
	view := hsm.createView(true, PhasePreCommit, "leader", []byte("view"), 15)
	view.proposedTState = []byte("proposal")
	hsm.views[view.hash] = view
	makeVote := func(blsIndex, pqIndex int) *HotstuffMessage {
		t.Helper()
		public := app.publicKeys[blsIndex].Serialize()
		msg := &HotstuffMessage{
			Code: MsgVotePrepare, Number: view.number, ViewId: view.hash, Id: "replica",
			PubKey: public, DataC: blsKeys[blsIndex].SignHash(crypto.Keccak256(view.proposedTState)).Serialize(),
		}
		if pqIndex >= 0 {
			digest := binding.Domain.Digest(view.number, view.proposedTState)
			signature, err := pqKeys[pqIndex].SignDeterministic(digest[:], &mldsa.Options{Context: PQVoteTContext})
			if err != nil {
				t.Fatal(err)
			}
			msg.PqVote = &PqVote{Ver: pqVoteVersion, Param: pqVoteMLDSA44, TSig: signature}
		}
		return msg
	}
	wrong := makeVote(3, 0)
	if err := hsm.HandleMessage(wrong); !errors.Is(err, ErrInsufficientQC) || view.prepareVoteInfo[0].pqVote != nil {
		t.Fatalf("wrong PQ signer affected the valid BLS vote: %v", err)
	}
	corrected := makeVote(3, 3)
	if err := hsm.HandleMessage(corrected); err != nil || len(view.prepareVoteInfo) != 1 || view.prepareVoteInfo[0].pqVote == nil {
		t.Fatalf("a correct retry did not upgrade its existing vote: %v", err)
	}
	corrected.PqVote.TSig[0] ^= 1
	invalid := makeVote(1, 0)
	if err := hsm.HandleMessage(invalid); !errors.Is(err, ErrInsufficientQC) {
		t.Fatal(err)
	}
	if err := hsm.HandleMessage(makeVote(4, -1)); !errors.Is(err, ErrInsufficientQC) {
		t.Fatal(err)
	}
	if err := hsm.HandleMessage(makeVote(0, 0)); err != nil {
		t.Fatal(err)
	}
	qc := view.qc["prepare"]
	if !bytes.Equal(qc.mask, []byte{0x1b}) || len(qc.pqVotes) != 2 ||
		qc.pqVotes[0].index != 0 || qc.pqVotes[1].index != 3 {
		t.Fatalf("mask or verified PQ signer order incorrect: mask %x, PQ count %d", qc.mask, len(qc.pqVotes))
	}
	if !verifyPQVote(view, qc.pqVotes[1].vote, binding, app.publicKeys[3].Serialize()) {
		t.Fatal("changing the message buffer changed the collected PQ vote")
	}
	decide := app.broadcasts[0]
	if decide.PqVote != nil || !VerifySignature(decide.DataB, decide.DataC, view.proposedTState, app.publicKeys, CalcThreshold(members)) {
		t.Fatal("optional PQ votes changed the BLS certificate or Decide encoding")
	}
}

func TestQCSignerMask(t *testing.T) {
	const members = 10
	signerIndexes := map[int]bool{0: true, 1: true, 3: true, 5: true, 6: true, 7: true, 9: true}
	app := &testApplication{}
	signers := make([]*VoteInfo, 0, len(signerIndexes))
	data := []byte("quorum state")
	for i := 0; i < members; i++ {
		secret, public := newTestKey(t)
		app.publicKeys = append(app.publicKeys, public)
		if signerIndexes[i] {
			signers = append(signers, &VoteInfo{
				Index: i, PubKey: public, KSign: signedHash(t, secret, data), ValidKSign: true,
			})
		}
	}
	hsm := NewHotstuffProtocolManager(app, nil, nil)
	v := hsm.createView(true, PhaseTryPropose, "leader", data, 1)
	if err := hsm.aggregateQC(v, "test", signers); err != nil {
		t.Fatal(err)
	}
	qc := v.qc["test"]
	if want := []byte{0xeb, 0x02}; !bytes.Equal(qc.mask, want) {
		t.Fatalf("signer mask = %x, want %x", qc.mask, want)
	}
	if !VerifySignature(qc.kSign.Serialize(), qc.mask, data, app.publicKeys, CalcThreshold(members)) {
		t.Fatal("valid signer mask failed quorum verification")
	}
	if got, want := MaskToExceptionIndexs(qc.mask, members), []int{2, 4, 8}; !reflect.DeepEqual(got, want) {
		t.Fatalf("exceptions = %v, want %v", got, want)
	}
}

func TestDecideBroadcastRetriesTotalFailureAndResendsToLateReplica(t *testing.T) {
	secret, public := newTestKey(t)
	sendErr := errors.New("one peer failed")
	app := &testApplication{
		self:            "leader",
		currentN:        30,
		publicKeys:      []*bls.PublicKey{public},
		broadcastResult: [][]error{{sendErr}, {nil, sendErr}},
	}
	hsm := NewHotstuffProtocolManager(app, secret, public)
	v := hsm.createView(true, PhasePreCommit, app.self, []byte("view-30"), 31)
	decide := &HotstuffMessage{Code: MsgDecide, Number: 31, ViewId: v.hash, Id: app.self}
	v.leaderMsg[MsgDecide] = decide
	hsm.views[v.hash] = v

	err := hsm.broadcastDecide(v, decide)
	if cause, retry := retryableCause(err); !retry || !errors.Is(cause, sendErr) {
		t.Fatalf("broadcastDecide error = %v, want retryable %v", err, sendErr)
	}
	if v.phaseAsLeader != PhasePreCommit {
		t.Fatalf("phase after total failure = %s, want PhasePreCommit", readablePhase(v.phaseAsLeader))
	}

	v.lastBroadcastAttempt = time.Now().Add(-pendingRetryInterval)
	if err := hsm.HandleMessage(&HotstuffMessage{Code: MsgTimer, Number: 30}); err != nil {
		t.Fatalf("timer Decide retry error: %v", err)
	}
	if v.phaseAsLeader != PhaseFinal {
		t.Fatalf("phase = %s, want PhaseFinal", readablePhase(v.phaseAsLeader))
	}

	vote := &HotstuffMessage{
		Code: MsgVotePrepare, Number: 31, ViewId: v.hash, Id: "late replica",
		PubKey: public.Serialize(), DataB: secret.SignHash(crypto.Keccak256([]byte("vote"))).Serialize(),
	}
	if err := hsm.handlePrepareVoteMsg(vote); err != nil {
		t.Fatalf("late VotePrepare error: %v", err)
	}
	if len(app.writes) != 1 || app.writes[0].Code != MsgDecide {
		t.Fatalf("writes = %#v, want one Decide", app.writes)
	}
}

func TestPendingHeightWindow(t *testing.T) {
	app := &testApplication{self: "replica", currentN: 100}
	hsm := NewHotstuffProtocolManager(app, nil, nil)

	for _, number := range []uint64{101, 102} {
		hsm.addToUnhandled(&HotstuffMessage{
			Code: MsgDecide, Number: number, ViewId: crypto.Keccak256Hash([]byte{byte(number)}), Id: "leader",
		})
	}
	hsm.addToUnhandled(&HotstuffMessage{
		Code: MsgDecide, Number: 103, ViewId: crypto.Keccak256Hash([]byte("too-far")), Id: "leader",
	})
	hsm.addToUnhandled(&HotstuffMessage{
		Code: MsgDecide, Number: 99, ViewId: crypto.Keccak256Hash([]byte("stale")), Id: "leader",
	})

	if len(hsm.unhandledMsg) != 2 {
		t.Fatalf("pending messages = %d, want the two in-window messages", len(hsm.unhandledMsg))
	}
}

func TestPendingLimits(t *testing.T) {
	app := &testApplication{self: "replica", currentN: 7}
	hsm := NewHotstuffProtocolManager(app, nil, nil)

	for i := 0; i < maxPendingPerSender+10; i++ {
		hsm.addToUnhandled(&HotstuffMessage{
			Code: MsgDecide, Number: 8,
			ViewId: crypto.Keccak256Hash([]byte{byte(i), byte(i >> 8)}),
			Id:     "one sender",
		})
	}
	if len(hsm.unhandledMsg) != maxPendingPerSender {
		t.Fatalf("per-sender pending messages = %d, want %d", len(hsm.unhandledMsg), maxPendingPerSender)
	}

	hsm = NewHotstuffProtocolManager(app, nil, nil)
	for i := 0; i < maxPendingMessages+25; i++ {
		hsm.addToUnhandled(&HotstuffMessage{
			Code: MsgDecide, Number: 8,
			ViewId: crypto.Keccak256Hash([]byte{byte(i), byte(i >> 8), 1}),
			Id:     "leader",
			PubKey: []byte{byte(i), byte(i >> 8), 2},
		})
	}
	if len(hsm.unhandledMsg) != maxPendingMessages {
		t.Fatalf("global pending messages = %d, want %d", len(hsm.unhandledMsg), maxPendingMessages)
	}
}

func TestPendingTTLAndExactDeduplication(t *testing.T) {
	app := &testApplication{self: "replica", currentN: 20}
	hsm := NewHotstuffProtocolManager(app, nil, nil)
	viewID := crypto.Keccak256Hash([]byte("view-21"))
	first := &HotstuffMessage{
		Code: MsgDecide, Number: 21, ViewId: viewID, Id: "leader", DataA: []byte("first"),
	}
	hsm.addToUnhandled(first)
	hsm.addToUnhandled(cloneHotstuffMessage(first))
	if len(hsm.unhandledMsg) != 1 {
		t.Fatalf("exact duplicate pending messages = %d, want 1", len(hsm.unhandledMsg))
	}
	differentPayload := cloneHotstuffMessage(first)
	differentPayload.DataA = []byte("changed payload")
	hsm.addToUnhandled(differentPayload)
	if len(hsm.unhandledMsg) != 2 {
		t.Fatalf("different signed payloads share a pending slot: messages = %d, want 2", len(hsm.unhandledMsg))
	}

	for _, msg := range hsm.unhandledMsg {
		msg.ReceivedAt = time.Now().Add(-pendingMessageTTL - time.Second)
	}

	if err := hsm.RetryPending(20); err != nil {
		t.Fatalf("RetryPending error: %v", err)
	}
	if len(hsm.unhandledMsg) != 0 {
		t.Fatalf("expired pending messages = %d, want 0", len(hsm.unhandledMsg))
	}
	if len(hsm.pendingBySender) != 0 {
		t.Fatalf("expired sender counters = %d, want 0", len(hsm.pendingBySender))
	}
}

func TestPendingRejectsNonCommitteePublicKey(t *testing.T) {
	_, member := newTestKey(t)
	_, outsider := newTestKey(t)
	app := &testApplication{self: "replica", currentN: 3, publicKeys: []*bls.PublicKey{member}}
	hsm := NewHotstuffProtocolManager(app, nil, nil)
	viewID := crypto.Keccak256Hash([]byte("view-4"))

	hsm.addToUnhandled(&HotstuffMessage{
		Code: MsgDecide, Number: 4, ViewId: viewID, Id: "leader", PubKey: outsider.Serialize(),
	})
	if len(hsm.unhandledMsg) != 0 {
		t.Fatal("message from a non-committee public key was retained")
	}
	hsm.addToUnhandled(&HotstuffMessage{
		Code: MsgDecide, Number: 4, ViewId: viewID, Id: "leader", PubKey: member.Serialize(),
	})
	if len(hsm.unhandledMsg) != 1 {
		t.Fatal("message from a committee public key was not retained")
	}
}

func TestDualQCRequiredAtActivation(t *testing.T) {
	t.Run("dual", func(t *testing.T) { testHotstuffPQActivation(t, false) })
	t.Run("PQ-only", func(t *testing.T) { testHotstuffPQActivation(t, true) })
}

func testHotstuffPQActivation(t *testing.T, pqOnly bool) {
	const height = 15
	committee := &PQVoteCommittee{
		Domain:     NewPQVoteDomain(common.Hash{1}, big.NewInt(16166), common.Hash{2}),
		PublicKeys: make(map[string][]byte),
	}
	viewState, proposal := []byte("authenticated view"), []byte("transaction state")
	makeApp := func(id string) *testApplication {
		app := &testApplication{self: id, currentN: height, current: viewState, leader: "leader",
			pqFork: height, proposeT: proposal, pqCommittee: committee}
		if pqOnly {
			app.pqDefault = height
		}
		return app
	}
	leader, replica := makeApp("leader"), makeApp("replica")
	blsKeys := make([]*bls.SecretKey, 4)
	pqKeys := make([]*mldsa.PrivateKey, len(blsKeys))
	for i, id := range []string{"leader", "replica", "third", "fourth"} {
		var pub *bls.PublicKey
		blsKeys[i], pub = newTestKey(t)
		leader.memberIDs = append(leader.memberIDs, id)
		leader.publicKeys = append(leader.publicKeys, pub)
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		pqKeys[i] = key
		committee.PublicKeys[string(pub.Serialize())] = key.PublicKey().Bytes()
	}
	replica.memberIDs, replica.publicKeys = leader.memberIDs, leader.publicKeys
	committee.LeaderBLS = leader.publicKeys[0].Serialize()
	makeVote := func(index int, code uint32, ctx string) *HotstuffMessage {
		t.Helper()
		state := proposal
		if code == MsgNewView {
			state = viewState
		}
		digest := committee.Domain.Digest(height, state)
		sig, err := pqKeys[index].SignDeterministic(digest[:], &mldsa.Options{Context: ctx})
		if err != nil {
			t.Fatal(err)
		}
		msg := &HotstuffMessage{
			Code: code, Number: height, ViewId: crypto.Keccak256Hash([]byte(leader.self), viewState),
			Id: leader.memberIDs[index], PubKey: leader.publicKeys[index].Serialize(),
			PqVote: &PqVote{Ver: pqVoteVersion, Param: pqVoteMLDSA44},
		}
		var legacy []byte
		if !pqOnly {
			legacy = blsKeys[index].SignHash(crypto.Keccak256(state)).Serialize()
		}
		if code == MsgNewView {
			msg.DataA, msg.DataB, msg.PqVote.KSig = state, legacy, sig
		} else {
			msg.DataC, msg.PqVote.TSig = legacy, sig
		}
		return msg
	}

	leaderHSM := NewHotstuffProtocolManager(leader, blsKeys[0], leader.publicKeys[0])
	leaderHSM.SetPQSigningKey(pqKeys[0])
	legacyView := makeVote(0, MsgNewView, PQVoteViewContext)
	legacyView.PqVote = nil
	legacyView.DataB = blsKeys[0].SignHash(crypto.Keccak256(viewState)).Serialize()
	if err := leaderHSM.HandleMessage(legacyView); !errors.Is(err, ErrInvalidPQVote) {
		t.Fatalf("BLS-only NewView at fork: %v", err)
	}
	for i, index := range []int{2, 0, 1} {
		vote := makeVote(index, MsgNewView, PQVoteViewContext)
		if pqOnly && index == 0 {
			// The mock CurrentState reports the next height.
			leader.currentN = height - 1
			if err := leaderHSM.NewView(); err != nil {
				t.Fatal(err)
			}
			leader.currentN = height
			vote = leader.writes[0]
			if len(vote.DataB) != 0 || vote.PqVote == nil {
				t.Fatal("NewView did not use only the registered ML-DSA key")
			}
		}
		err := leaderHSM.HandleMessage(vote)
		if i < 2 && !errors.Is(err, ErrInsufficientQC) || i == 2 && err != nil {
			t.Fatalf("NewView %d: %v", i, err)
		}
	}
	if len(leader.broadcasts) != 1 || leader.broadcasts[0].Code != MsgPrepare {
		t.Fatal("threshold of three NewView votes did not produce Prepare")
	}
	prepare := leader.broadcasts[0]
	if !bytes.Equal(prepare.DataD, []byte{7}) || pqQCCount(prepare.pqCertificate()) != 3 {
		t.Fatal("invalid NewView QC mask or signature count")
	}

	replicaHSM := NewHotstuffProtocolManager(replica, blsKeys[1], replica.publicKeys[1])
	replicaHSM.SetPQSigningKey(pqKeys[1])
	if pqOnly {
		if len(prepare.DataC) != 0 || len(prepare.LeaderSig) != 1+mldsa.MLDSA44SignatureSize ||
			prepare.LeaderSig[0] != prepareSignaturePQ {
			t.Fatal("Prepare carried a BLS signature or lacked an ML-DSA leader signature")
		}
		wrongLeader := cloneHotstuffMessage(prepare)
		wrongLeader.LeaderSig = append([]byte{prepareSignatureV1}, blsKeys[0].SignHash(prepareDigest(wrongLeader)).Serialize()...)
		if err := replicaHSM.HandleMessage(wrongLeader); !errors.Is(err, ErrPrepareBadLeader) {
			t.Fatalf("BLS Prepare signature accepted at P3: %v", err)
		}
		changed := cloneHotstuffMessage(prepare)
		changed.DataB[0] ^= 1
		if err := replicaHSM.HandleMessage(changed); !errors.Is(err, ErrPrepareBadLeader) {
			t.Fatalf("changed Prepare authenticated: %v", err)
		}
		if !replicaHSM.validPendingMessage(prepare) {
			t.Fatal("valid PQ Prepare was rejected from the pending queue")
		}
		if err := leaderHSM.HandleMessage(legacyView); !errors.Is(err, ErrInvalidPQVote) {
			t.Fatalf("late NewView without ML-DSA accepted: %v", err)
		}
	}
	missing := cloneHotstuffMessage(prepare)
	missing.PqQC = nil
	if err := replicaHSM.HandleMessage(missing); !errors.Is(err, ErrInvalidHighQC) || replica.onProposeCalls != 0 {
		t.Fatalf("BLS-only high QC was accepted: %v", err)
	}
	wrongHeight := cloneHotstuffMessage(prepare)
	wrongHeight.Number--
	if err := replicaHSM.HandleMessage(wrongHeight); !errors.Is(err, ErrViewIdNotMatch) {
		t.Fatalf("wrong-height Prepare: %v", err)
	}
	if err := replicaHSM.HandleMessage(prepare); err != nil || len(replica.writes) != 1 || replica.writes[0].PqVote == nil {
		t.Fatalf("valid Prepare did not produce an ML-DSA vote: %v", err)
	}
	if pqOnly && (len(replica.writes[0].DataB) != 0 || len(replica.writes[0].DataC) != 0) {
		t.Fatal("post-fork Prepare vote included a BLS signature")
	}

	legacyVote := makeVote(0, MsgVotePrepare, PQVoteTContext)
	legacyVote.PqVote = nil
	legacyVote.DataC = blsKeys[0].SignHash(crypto.Keccak256(proposal)).Serialize()
	if err := leaderHSM.HandleMessage(legacyVote); !errors.Is(err, ErrInvalidPQVote) {
		t.Fatalf("BLS-only Prepare vote at fork: %v", err)
	}
	invalidVote := makeVote(0, MsgVotePrepare, PQVoteViewContext)
	if err := leaderHSM.HandleMessage(invalidVote); !errors.Is(err, ErrInvalidPQVote) {
		t.Fatalf("Prepare vote using NewView context: %v", err)
	}
	for i, vote := range []*HotstuffMessage{
		makeVote(2, MsgVotePrepare, PQVoteTContext), replica.writes[0], makeVote(0, MsgVotePrepare, PQVoteTContext),
	} {
		err := leaderHSM.HandleMessage(vote)
		if i < 2 && !errors.Is(err, ErrInsufficientQC) || i == 2 && err != nil {
			t.Fatalf("Prepare vote %d: %v", i, err)
		}
	}
	if len(leader.broadcasts) != 2 || leader.broadcasts[1].Code != MsgDecide {
		t.Fatal("threshold of three Prepare votes did not produce Decide")
	}
	decide := leader.broadcasts[1]

	for _, tc := range []struct {
		name string
		edit func(*HotstuffMessage)
	}{
		{"missing ML-DSA", func(m *HotstuffMessage) { m.PqQC = nil }},
		{"NewView QC substituted", func(m *HotstuffMessage) { m.PqQC = prepare.PqQC }},
		{"wrong height", func(m *HotstuffMessage) { m.Number-- }},
		{"different signature count", func(m *HotstuffMessage) { binary.BigEndian.PutUint16((*m.PqQC)[1:], 2) }},
		{"padded mask", func(m *HotstuffMessage) { m.DataC = append(m.DataC, 0) }},
		{"out-of-range bit", func(m *HotstuffMessage) { m.DataC[0] |= 0x80 }},
		{"bad last signature", func(m *HotstuffMessage) { (*m.PqQC)[len(*m.PqQC)-1] ^= 1 }},
		{"wrong BLS field for mode", func(m *HotstuffMessage) {
			if pqOnly {
				m.DataB = legacyVote.DataC
			} else {
				m.DataB = nil
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := cloneHotstuffMessage(decide)
			tc.edit(bad)
			err := replicaHSM.HandleMessage(bad)
			if !errors.Is(err, ErrInvalidPQQC) || len(replicaHSM.unhandledMsg) != 0 || replica.onViewDoneCalls != 0 {
				t.Fatalf("invalid Decide should be dropped before finalization: %v", err)
			}
		})
	}

	replica.onViewDoneErr = types.ErrInvalidSignature
	if err := replicaHSM.HandleMessage(decide); !errors.Is(err, types.ErrInvalidSignature) || len(replicaHSM.unhandledMsg) != 0 {
		t.Fatalf("invalid persisted certificate should not be retried: %v", err)
	}
	replica.onViewDoneErr = nil
	if err := replicaHSM.HandleMessage(decide); err != nil {
		t.Fatalf("valid Decide: %v", err)
	}
	finalized := replica.finalized
	if pqOnly {
		if len(decide.DataA) != 0 || len(decide.DataB) != 0 || len(finalized.Sign) != 0 {
			t.Fatal("post-fork finalization included a BLS signature")
		}
		encoded, err := EncodePQOnlyQC(finalized.PqQC)
		if err != nil || len(encoded) != 6+3*mldsa.MLDSA44SignatureSize {
			t.Fatalf("wrong PQ-only certificate length: %v", err)
		}
		cert, err := DecodePQOnlyQC(encoded)
		if err != nil || !bytes.Equal(cert, decide.pqCertificate()) {
			t.Fatalf("invalid PQ-only certificate: %v", err)
		}
		if _, _, err := DecodeDualQC(encoded); !errors.Is(err, ErrInvalidPQQC) {
			t.Fatalf("accepted PQ-only certificate as dual: %v", err)
		}
		cached := leaderHSM.finalizedViews[legacyView.ViewId]
		if err := validateFinalizedNewView(legacyView.ViewId, cached, legacyView); !errors.Is(err, ErrInvalidPQVote) {
			t.Fatalf("BLS-only finalized recovery accepted: %v", err)
		}
		if err := validateFinalizedNewView(legacyView.ViewId, cached, makeVote(1, MsgNewView, PQVoteViewContext)); err != nil {
			t.Fatalf("ML-DSA finalized recovery rejected: %v", err)
		}
		return
	}
	encoded, err := EncodeDualQC(finalized.Sign, finalized.PqQC)
	if err != nil || len(encoded) != 38+3*mldsa.MLDSA44SignatureSize {
		t.Fatalf("finalized envelope has wrong length or shape: %v", err)
	}
	legacy, pqQC, err := DecodeDualQC(encoded)
	if err != nil || !bytes.Equal(legacy, decide.DataB) || !bytes.Equal(pqQC, decide.pqCertificate()) {
		t.Fatalf("finalization did not preserve the certificate: %v", err)
	}
	if _, _, err := DecodeDualQC(legacy); !errors.Is(err, ErrInvalidPQQC) {
		t.Fatalf("accepted legacy certificate as v2: %v", err)
	}
}

func TestPQCertificateWireAndPendingIdentity(t *testing.T) {
	certificate := []byte{2, 0, 1, 5}
	original := &HotstuffMessage{Code: MsgDecide, PqQC: &certificate}
	encoded, err := protobuf.Encode(original)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Certificate []byte `protobuf:"15"`
	}
	if err := protobuf.Decode(encoded, &wire); err != nil || !bytes.Equal(wire.Certificate, certificate) {
		t.Fatalf("field 15 did not round-trip: %v", err)
	}
	var decoded HotstuffMessage
	if err := protobuf.Decode(encoded, &decoded); err != nil || !bytes.Equal(decoded.pqCertificate(), certificate) {
		t.Fatalf("message did not recover field 15: %v", err)
	}
	copied := cloneHotstuffMessage(&decoded)
	key, err := pendingMessageKey(&decoded)
	if err != nil {
		t.Fatal(err)
	}
	(*copied.PqQC)[3]++
	otherKey, err := pendingMessageKey(copied)
	if err != nil || key == otherKey || (*decoded.PqQC)[3] != 5 {
		t.Fatalf("pending copy or key did not preserve certificate identity: %v", err)
	}
}
