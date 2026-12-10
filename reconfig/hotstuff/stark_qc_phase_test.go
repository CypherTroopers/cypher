package hotstuff

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/binary"
	"errors"
	"math/big"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/crypto/bls"
	"github.com/cypherium/cypher/rlp"
	"go.dedis.ch/protobuf"
)

type hybridSTARKFixture struct {
	app       *starkTestApplication
	hsm       *HotstuffProtocolManager
	view      *View
	message   *HotstuffMessage
	keys      []*bls.SecretKey
	nativeQC  []byte
	proof     []byte
	statement STARKQCStatement
	checks    int
}

// The verifier below is a statement-binding test double, not a STARK
// implementation. The native fallback and BLS signatures use actual keys.
func newHybridSTARKFixture(t *testing.T, height, defaultHeight uint64) *hybridSTARKFixture {
	t.Helper()
	f := &hybridSTARKFixture{proof: []byte("statement-bound test proof")}
	committee := &PQVoteCommittee{
		Domain:     NewPQVoteDomain(common.Hash{1}, big.NewInt(16166), common.Hash{2}),
		PublicKeys: make(map[string][]byte),
	}
	state, mask := []byte("P2 block proposal"), []byte{7}
	f.app = &starkTestApplication{testApplication: &testApplication{
		self: "replica", leader: "leader", currentN: height, current: []byte("parent view"),
		pqFork: 10, pqDefault: defaultHeight, pqCommittee: committee,
	}, fork: 20}
	f.nativeQC = binary.BigEndian.AppendUint16([]byte{pqVoteMLDSA44}, 3)
	for index := 0; index < 4; index++ {
		secret, public := newTestKey(t)
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		f.keys = append(f.keys, secret)
		f.app.publicKeys = append(f.app.publicKeys, public)
		committee.PublicKeys[string(public.Serialize())] = key.PublicKey().Bytes()
		if index < 3 {
			digest := committee.Domain.Digest(height, state)
			signature, err := key.SignDeterministic(digest[:], &mldsa.Options{Context: PQVoteTContext})
			if err != nil {
				t.Fatal(err)
			}
			f.nativeQC = append(f.nativeQC, signature...)
		}
	}
	var err error
	f.statement, err = newSTARKQCStatement(mask, state, f.app.publicKeys, committee, height)
	if err != nil {
		t.Fatal(err)
	}
	f.app.verify = func(statement STARKQCStatement, proof []byte) error {
		f.checks++
		if !reflect.DeepEqual(statement, f.statement) || !bytes.Equal(proof, f.proof) {
			return errors.New("proof does not match statement")
		}
		return nil
	}
	f.hsm = NewHotstuffProtocolManager(f.app, nil, nil)
	f.view = f.hsm.createView(false, PhaseDecide, f.app.leader, f.app.current, height)
	f.view.proposedTState = state
	f.hsm.views[f.view.hash] = f.view
	pqQC, err := types.EncodeSTARKQC(f.proof)
	if err != nil {
		t.Fatal(err)
	}
	f.message = &HotstuffMessage{Code: MsgDecide, Number: height, ViewId: f.view.hash, Id: f.app.leader,
		PubKey: f.app.publicKeys[0].Serialize(), DataC: mask, PqQC: &pqQC}
	if !f.app.IsPQDefault(height) {
		f.message.DataB = f.signState(state, []int{0, 1, 2})
	}
	return f
}

func (f *hybridSTARKFixture) signState(state []byte, signers []int) []byte {
	signature := f.keys[signers[0]].SignHash(crypto.Keccak256(state))
	for _, index := range signers[1:] {
		signature.Add(f.keys[index].SignHash(crypto.Keccak256(state)))
	}
	return signature.Serialize()
}

func TestSTARKQCPhaseBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name          string
		height        uint64
		defaultHeight uint64
		accept        bool
	}{
		{"P2 minus one", 19, 30, false},
		{"P2", 20, 30, true},
		{"P2 plus one", 21, 30, true},
		{"P3 minus one", 29, 30, true},
		{"P3", 30, 30, true},
		{"P3 plus one", 31, 30, true},
		{"P2 with P3 unscheduled", 20, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newHybridSTARKFixture(t, tc.height, tc.defaultHeight)
			m := f.message
			if got := f.hsm.validDecideCertificate(m); got != tc.accept {
				t.Fatalf("certificate framing accepted = %v, want %v", got, tc.accept)
			}
			if got := f.hsm.verifyViewQC(f.view, m.DataB, m.pqCertificate(), m.DataC, f.view.proposedTState, PQVoteTContext); got != tc.accept {
				t.Fatalf("QC verification accepted = %v, want %v", got, tc.accept)
			}
			wrongMode := cloneHotstuffMessage(m)
			if f.app.IsPQDefault(tc.height) {
				wrongMode.DataB = f.signState(f.view.proposedTState, []int{0, 1, 2})
			} else {
				wrongMode.DataB = nil
			}
			if f.hsm.validDecideCertificate(wrongMode) ||
				f.hsm.verifyViewQC(f.view, wrongMode.DataB, wrongMode.pqCertificate(), wrongMode.DataC, f.view.proposedTState, PQVoteTContext) {
				t.Fatal("QC accepted with the wrong BLS requirement for the phase")
			}
			if f.hsm.verifyViewQC(f.view, m.DataB, m.pqCertificate(), m.DataC, f.view.proposedTState, PQVoteViewContext) {
				t.Fatal("transaction-state STARK proof accepted as a NewView QC")
			}
		})
	}
}

func TestHybridSTARKQCAuthenticatesBothParts(t *testing.T) {
	f := newHybridSTARKFixture(t, 20, 30)
	m := f.message
	verify := func(blsSig, pqQC, mask, state []byte, committee *PQVoteCommittee, height uint64) bool {
		return VerifyHybridSTARKQC(blsSig, pqQC, mask, state, f.app.publicKeys, committee, height, f.app.verify)
	}
	if !verify(m.DataB, m.pqCertificate(), m.DataC, f.view.proposedTState, f.app.pqCommittee, 20) {
		t.Fatal("valid dual STARK QC rejected")
	}
	for _, invalidBLS := range [][]byte{
		nil,
		m.DataB[:len(m.DataB)-1],
		f.signState([]byte("another block"), []int{0, 1, 2}),
		f.signState(f.view.proposedTState, []int{0, 1, 3}),
	} {
		before := f.checks
		if verify(invalidBLS, m.pqCertificate(), m.DataC, f.view.proposedTState, f.app.pqCommittee, 20) {
			t.Fatal("invalid or differently bound BLS signature accepted")
		}
		if f.checks != before {
			t.Fatal("expensive proof verification ran after BLS rejection")
		}
	}
	for _, invalidMask := range [][]byte{{1}, {7, 0}, {0x87}, {0x0b}} {
		if verify(m.DataB, m.pqCertificate(), invalidMask, f.view.proposedTState, f.app.pqCommittee, 20) {
			t.Fatal("noncanonical, subquorum or different signer mask accepted")
		}
	}
	badProof := bytes.Clone(m.pqCertificate())
	badProof[len(badProof)-1] ^= 1
	if verify(m.DataB, badProof, m.DataC, f.view.proposedTState, f.app.pqCommittee, 20) {
		t.Fatal("invalid PQ proof accepted alongside a valid BLS signature")
	}
	if verify(m.DataB, m.pqCertificate(), m.DataC, f.view.proposedTState, f.app.pqCommittee, 21) {
		t.Fatal("PQ proof accepted at a different transaction height")
	}
	changedCommittee := *f.app.pqCommittee
	changedCommittee.Domain = NewPQVoteDomain(common.Hash{1}, big.NewInt(16167), common.Hash{2})
	if verify(m.DataB, m.pqCertificate(), m.DataC, f.view.proposedTState, &changedCommittee, 20) {
		t.Fatal("PQ proof accepted on a different chain")
	}
	changedCommittee.Domain = NewPQVoteDomain(common.Hash{1}, big.NewInt(16166), common.Hash{3})
	if verify(m.DataB, m.pqCertificate(), m.DataC, f.view.proposedTState, &changedCommittee, 20) {
		t.Fatal("PQ proof accepted for a different signing committee block")
	}
	if VerifyHybridSTARKQC(m.DataB, m.pqCertificate(), m.DataC, f.view.proposedTState, f.app.publicKeys, f.app.pqCommittee, 20, nil) {
		t.Fatal("QC accepted without a configured proof verifier")
	}
}

func TestHybridSTARKFinalityRoundBinding(t *testing.T) {
	f := newHybridSTARKFixture(t, 20, 30)
	commitState := types.FinalityVoteState(7, f.view.proposedTState)
	var err error
	f.statement, err = newSTARKQCStatement(f.message.DataC, commitState, f.app.publicKeys, f.app.pqCommittee, 20)
	if err != nil {
		t.Fatal(err)
	}
	blsSig := f.signState(commitState, []int{0, 1, 2})
	if !VerifyHybridSTARKQC(blsSig, f.message.pqCertificate(), f.message.DataC, commitState,
		f.app.publicKeys, f.app.pqCommittee, 20, f.app.verify) {
		t.Fatal("round-bound commit QC rejected")
	}
	changedRound := types.FinalityVoteState(8, f.view.proposedTState)
	if VerifyHybridSTARKQC(blsSig, f.message.pqCertificate(), f.message.DataC, changedRound,
		f.app.publicKeys, f.app.pqCommittee, 20, f.app.verify) {
		t.Fatal("commit signature replayed in another round")
	}
	// Even a new valid BLS signature cannot transplant the earlier PQ proof.
	newBLSSig := f.signState(changedRound, []int{0, 1, 2})
	if VerifyHybridSTARKQC(newBLSSig, f.message.pqCertificate(), f.message.DataC, changedRound,
		f.app.publicKeys, f.app.pqCommittee, 20, f.app.verify) {
		t.Fatal("earlier PQ proof transplanted into a different round")
	}
}

func TestP2STARKDecideRecoversLaggingReplica(t *testing.T) {
	testFinalitySTARKDecide(t, false)
}

type starkFinalityTestApplication struct {
	*pqFinalityTestApplication
	fork   uint64
	verify STARKQCVerifier
	prove  STARKQCProver
}

func (a *starkFinalityTestApplication) STARKQCVerifier(height uint64) STARKQCVerifier {
	if a.fork == 0 || height < a.fork {
		return nil
	}
	return a.verify
}

func (a *starkFinalityTestApplication) STARKQCProver(height uint64) STARKQCProver {
	if a.fork == 0 || height < a.fork {
		return nil
	}
	return a.prove
}

func finalityTestWire(t *testing.T, message *HotstuffMessage) *pqFinalityWire {
	t.Helper()
	if message == nil || message.Finality == nil {
		t.Fatal("missing finality message")
	}
	wire, err := decodeFinalityWire(*message.Finality)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func finalityTestCertificate(t *testing.T, wire *pqFinalityWire) *pqFinalityCertificate {
	t.Helper()
	var qc pqFinalityCertificate
	if err := rlp.DecodeBytes(wire.Justify, &qc); err != nil {
		t.Fatal(err)
	}
	return &qc
}

// These helpers drive the public P1+ message route. The leader re-signs each
// malformed certificate so rejection checks the QC, not only the message seal.
func testFinalityActivation(t *testing.T, pqOnly bool) {
	t.Helper()
	c := newPQFinalityCluster(t, pqOnly)
	var decide, precommit *HotstuffMessage
	c.drop = func(_ int, message *HotstuffMessage) bool {
		if message.Code == MsgPreCommit {
			precommit = message
		}
		if message.Code == MsgDecide {
			decide = message
			return true
		}
		return false
	}
	c.start(0, 1, 2, 3)
	leader := c.nodes[0]
	newView := c.queue[0].message
	for _, quantumMissing := range []bool{true, false} {
		wire := finalityTestWire(t, newView)
		if quantumMissing {
			wire.PQ = nil
		} else if pqOnly {
			wire.BLS = c.classical[0].SignHash([]byte("unexpected BLS")).Serialize()
		} else {
			wire.BLS = nil
		}
		bad := *newView
		data := finalityEncode(wire)
		bad.Finality = &data
		if err := leader.HandleMessage(&bad); !errors.Is(err, ErrInvalidPQVote) {
			t.Fatalf("invalid NewView authentication accepted: %v", err)
		}
	}
	wire := finalityTestWire(t, newView)
	wire.RoundPQ = nil
	badRound, err := leader.finalityMessage(leader.pqFinality, MsgNewView, wire, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := leader.HandleMessage(badRound); !errors.Is(err, ErrInvalidPQVote) {
		t.Fatalf("authenticated report without a round vote accepted: %v", err)
	}
	c.drain()
	if decide == nil || precommit == nil {
		t.Fatal("three-phase protocol did not produce a final certificate")
	}
	preparedQC := finalityTestWire(t, precommit).Justify
	for _, tc := range []struct {
		name string
		edit func(*pqFinalityCertificate)
	}{
		{"missing ML-DSA", func(qc *pqFinalityCertificate) { qc.PQ = nil }},
		{"Prepare QC substituted", func(qc *pqFinalityCertificate) {
			if err := rlp.DecodeBytes(preparedQC, qc); err != nil {
				t.Fatal(err)
			}
		}},
		{"different round", func(qc *pqFinalityCertificate) { qc.Round++ }},
		{"different signature count", func(qc *pqFinalityCertificate) { binary.BigEndian.PutUint16(qc.PQ[1:], 2) }},
		{"padded mask", func(qc *pqFinalityCertificate) { qc.Mask = append(qc.Mask, 0) }},
		{"out of range signer", func(qc *pqFinalityCertificate) { qc.Mask[0] |= 0x80 }},
		{"bad last signature", func(qc *pqFinalityCertificate) { qc.PQ[len(qc.PQ)-1] ^= 1 }},
		{"wrong BLS field for phase", func(qc *pqFinalityCertificate) {
			if pqOnly {
				qc.BLS = c.classical[0].SignHash([]byte("unexpected BLS")).Serialize()
			} else {
				qc.BLS = nil
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := finalityTestWire(t, decide)
			qc := finalityTestCertificate(t, wire)
			tc.edit(qc)
			wire.Justify = finalityEncode(qc)
			bad, err := leader.finalityMessage(leader.pqFinality, MsgDecide, wire, true)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.nodes[1].HandleMessage(bad); !errors.Is(err, ErrInvalidCommitQC) || c.apps[1].onViewDoneCalls != 0 {
				t.Fatalf("invalid final certificate was not rejected: %v", err)
			}
		})
	}
	wrongHeight := *decide
	wrongHeight.Number--
	if err := c.nodes[1].HandleMessage(&wrongHeight); !errors.Is(err, ErrViewIdNotMatch) {
		t.Fatalf("wrong-height Decide accepted: %v", err)
	}
	legacyFields := *decide
	legacyFields.DataB = []byte{1}
	if err := c.nodes[1].HandleMessage(&legacyFields); !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("mixed old/new certificate fields accepted: %v", err)
	}
	if err := c.nodes[1].HandleMessage(decide); err != nil {
		t.Fatal(err)
	}
	finalized := c.apps[1].finalized
	if finalized == nil || finalized.Round != 1 || c.apps[1].onViewDoneCalls != 1 {
		t.Fatal("valid round-bound commit was not finalized exactly once")
	}
	state := types.FinalityVoteState(finalized.Round, finalized.State)
	var inner []byte
	if pqOnly {
		if len(finalized.Sign) != 0 || !VerifyPQOnlyQC(finalized.PqQC, finalized.Mask, state, c.apps[1].publicKeys, c.apps[1].pqCommittee, 10, PQVoteTContext) {
			t.Fatal("P3 final certificate retained BLS or lost ML-DSA authentication")
		}
		inner, err = EncodePQOnlyQC(finalized.PqQC)
	} else {
		if !VerifyDualQC(finalized.Sign, finalized.PqQC, finalized.Mask, state, c.apps[1].publicKeys, c.apps[1].pqCommittee, 10, PQVoteTContext) {
			t.Fatal("P1 final certificate did not retain both signatures")
		}
		inner, err = EncodeDualQC(finalized.Sign, finalized.PqQC)
	}
	if err != nil {
		t.Fatal(err)
	}
	outer, err := types.EncodeFinalityQC(finalized.Round, inner)
	if err != nil {
		t.Fatal(err)
	}
	round, decoded, err := types.DecodeFinalityQC(outer)
	if err != nil || round != finalized.Round || !bytes.Equal(decoded, inner) {
		t.Fatalf("block framing changed the final certificate: %v", err)
	}
}

func testFinalitySTARKDecide(t *testing.T, pqOnly bool) {
	t.Helper()
	c := newPQFinalityCluster(t, pqOnly)
	var decide *HotstuffMessage
	c.drop = func(target int, message *HotstuffMessage) bool {
		if message.Code == MsgDecide {
			decide = message
			return true
		}
		return target == 3
	}
	c.start(0, 1, 2)
	c.drain()
	wire := finalityTestWire(t, decide)
	qc := finalityTestCertificate(t, wire)
	state := types.FinalityVoteState(wire.Round, wire.Proposal)
	statement, err := newSTARKQCStatement(qc.Mask, state, c.apps[3].publicKeys, c.apps[3].pqCommittee, 10)
	if err != nil {
		t.Fatal(err)
	}
	proof := bytes.Repeat([]byte{0x42}, 267519)
	checks := 0
	app := &starkFinalityTestApplication{pqFinalityTestApplication: c.apps[3], fork: 11}
	app.verify = func(actual STARKQCStatement, received []byte) error {
		checks++
		if !reflect.DeepEqual(actual, statement) || !bytes.Equal(received, proof) {
			return errors.New("test proof does not match the final commit statement")
		}
		return nil
	}
	c.nodes[3].app = app
	qc.PQ, err = types.EncodeSTARKQC(proof)
	if err != nil {
		t.Fatal(err)
	}
	wire.Justify = finalityEncode(qc)
	leader := c.nodes[0]
	message, err := leader.finalityMessage(leader.pqFinality, MsgDecide, wire, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.nodes[3].HandleMessage(message); !errors.Is(err, ErrInvalidCommitQC) || checks != 0 {
		t.Fatalf("STARK certificate before P2: %v, proof checks %d", err, checks)
	}
	app.fork = 10
	for _, tc := range []struct {
		name string
		edit func(*pqFinalityCertificate)
	}{
		{"subquorum", func(qc *pqFinalityCertificate) { qc.Mask = []byte{1} }},
		{"oversized proof", func(qc *pqFinalityCertificate) {
			oversized := make([]byte, types.MaxSTARKQCSize+1)
			copy(oversized, qc.PQ)
			qc.PQ = oversized
		}},
		{"wrong BLS field for phase", func(qc *pqFinalityCertificate) {
			if pqOnly {
				qc.BLS = c.classical[0].SignHash([]byte("unexpected BLS")).Serialize()
			} else {
				qc.BLS = nil
			}
		}},
		{"wrong commit phase", func(qc *pqFinalityCertificate) { qc.Phase = pqPreparePhase }},
		{"different round", func(qc *pqFinalityCertificate) { qc.Round++ }},
		{"altered proof", func(qc *pqFinalityCertificate) { qc.PQ[len(qc.PQ)-1] ^= 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			badWire := finalityTestWire(t, message)
			badQC := finalityTestCertificate(t, badWire)
			tc.edit(badQC)
			badWire.Justify = finalityEncode(badQC)
			bad, err := leader.finalityMessage(leader.pqFinality, MsgDecide, badWire, true)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.nodes[3].HandleMessage(bad); !errors.Is(err, ErrInvalidCommitQC) || app.onViewDoneCalls != 0 {
				t.Fatalf("invalid STARK commit was not rejected: %v", err)
			}
		})
	}
	if checks != 1 {
		t.Fatalf("structural or classical failures reached the proof backend: %d checks", checks)
	}
	encoded, err := protobuf.Encode(message)
	if err != nil {
		t.Fatal(err)
	}
	var decoded HotstuffMessage
	if err := protobuf.Decode(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Finality == nil || !bytes.Equal(*decoded.Finality, *message.Finality) {
		t.Fatal("protobuf truncated the large final certificate")
	}
	if err := c.nodes[3].HandleMessage(&decoded); err != nil {
		t.Fatalf("lagging replica could not verify a complete final certificate: %v", err)
	}
	finalized := app.finalized
	if finalized == nil || finalized.Round != 1 || app.onViewDoneCalls != 1 || checks != 2 ||
		!bytes.Equal(finalized.PqQC, qc.PQ) || !bytes.Equal(finalized.Sign, qc.BLS) || len(c.nodes[3].unhandledMsg) != 0 {
		t.Fatal("finalization lost the certificate or depended on earlier phase delivery")
	}
	inner := finalized.PqQC
	if !pqOnly {
		inner, err = types.EncodeHybridSTARKQC(finalized.Sign, finalized.PqQC)
		if err != nil {
			t.Fatal(err)
		}
	}
	outer, err := types.EncodeFinalityQC(finalized.Round, inner)
	if err != nil {
		t.Fatal(err)
	}
	round, restored, err := types.DecodeFinalityQC(outer)
	if err != nil || round != 1 || !bytes.Equal(restored, inner) {
		t.Fatalf("block envelope changed the STARK certificate: %v", err)
	}
}

func TestSTARKProvingPreservesPhaseAuthentication(t *testing.T) {
	for _, tc := range []struct {
		name          string
		height        uint64
		defaultHeight uint64
		fail          bool
	}{
		{"P2 minus one", 19, 30, false},
		{"P2 activation", 20, 30, false},
		{"P2 plus one", 21, 30, false},
		{"P3 minus one", 29, 30, false},
		{"P3 activation", 30, 30, false},
		{"P3 plus one", 31, 30, false},
		{"P2 proof with P3 unscheduled", 20, 0, false},
		{"P2 native fallback", 20, 30, true},
		{"P3 native fallback", 30, 30, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pqOnly := tc.defaultHeight != 0 && tc.height >= tc.defaultHeight
			active := tc.height >= 20
			c := newPQFinalityCluster(t, pqOnly)
			for _, app := range c.apps {
				app.currentN, app.pqDefault = tc.height, tc.defaultHeight
			}
			var proveCalls atomic.Int32
			// A statement-binding test double exercises host framing and the
			// actual native witness; it is not a cryptographic STARK prover.
			proofFor := func(statement STARKQCStatement) []byte {
				return crypto.Keccak256(finalityEncode(statement))
			}
			verify := func(statement STARKQCStatement, proof []byte) error {
				expected := c.apps[0].pqCommittee.Domain.Digest(tc.height, types.FinalityVoteState(1, c.apps[0].proposeT))
				if statement.Digest != expected || !bytes.Equal(proof, proofFor(statement)) {
					return errors.New("proof is not bound to this round's commit state")
				}
				return nil
			}
			prove := func(_ context.Context, statement STARKQCStatement, signatures []byte) ([]byte, error) {
				proveCalls.Add(1)
				if len(statement.PublicKeys) != 3 || len(signatures) != 3*mldsa.MLDSA44SignatureSize {
					return nil, errors.New("incorrect native quorum witness")
				}
				for i, encoded := range statement.PublicKeys {
					key, err := mldsa.NewPublicKey(mldsa.MLDSA44(), encoded)
					if err != nil || mldsa.Verify(key, statement.Digest[:], signatures[i*mldsa.MLDSA44SignatureSize:(i+1)*mldsa.MLDSA44SignatureSize], &mldsa.Options{Context: PQVoteTContext}) != nil {
						return nil, errors.New("invalid round-bound native witness")
					}
				}
				if tc.fail {
					return nil, errors.New("test prover unavailable")
				}
				return proofFor(statement), nil
			}
			for i, app := range c.apps {
				c.nodes[i].app = &starkFinalityTestApplication{pqFinalityTestApplication: app, fork: 20, verify: verify, prove: prove}
			}
			c.start(0, 1, 2, 3)
			c.drain()
			var originalBLS []byte
			if active {
				job := c.nodes[0].pqFinality.job
				if job == nil {
					t.Fatal("active P2/P3 did not schedule the commit proof")
				}
				t.Cleanup(job.cancel)
				originalBLS = bytes.Clone(job.qc.BLS)
				select {
				case result := <-job.done:
					if (result.err != nil) != tc.fail {
						t.Fatalf("proof result: %v", result.err)
					}
					job.done <- result
				case <-time.After(5 * time.Second):
					t.Fatal("test prover did not finish")
				}
				if err := c.nodes[0].HandleMessage(&HotstuffMessage{Code: MsgTimer}); err != nil {
					t.Fatal(err)
				}
				c.drain()
			} else if proveCalls.Load() != 0 {
				t.Fatal("prover ran before the P2 activation height")
			}
			for i, app := range c.apps {
				finalized := app.finalized
				if finalized == nil || app.onViewDoneCalls != 1 {
					t.Fatalf("replica %d did not finalize", i)
				}
				if active && !bytes.Equal(finalized.Sign, originalBLS) {
					t.Fatal("proving changed the classical part of the commit certificate")
				}
				proofExpected := active && !tc.fail
				if types.IsSTARKQC(finalized.PqQC) != proofExpected {
					t.Fatal("incorrect STARK/native fallback format")
				}
				state := types.FinalityVoteState(finalized.Round, finalized.State)
				valid := false
				if proofExpected && pqOnly {
					valid = len(finalized.Sign) == 0 && VerifySTARKQC(finalized.PqQC, finalized.Mask, state, app.publicKeys, app.pqCommittee, tc.height, verify)
				} else if proofExpected {
					valid = VerifyHybridSTARKQC(finalized.Sign, finalized.PqQC, finalized.Mask, state, app.publicKeys, app.pqCommittee, tc.height, verify)
				} else if pqOnly {
					valid = len(finalized.Sign) == 0 && VerifyPQOnlyQC(finalized.PqQC, finalized.Mask, state, app.publicKeys, app.pqCommittee, tc.height, PQVoteTContext)
				} else {
					valid = VerifyDualQC(finalized.Sign, finalized.PqQC, finalized.Mask, state, app.publicKeys, app.pqCommittee, tc.height, PQVoteTContext)
				}
				if !valid {
					t.Fatal("final certificate does not authenticate this phase and round")
				}
			}
			if active && proveCalls.Load() != 1 {
				t.Fatalf("expected one frozen proving witness, got %d", proveCalls.Load())
			}
		})
	}
}
