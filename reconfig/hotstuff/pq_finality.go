package hotstuff

// The P1 protocol uses three voting phases. A prepare vote is never a final
// block signature. Round changes carry the highest prepared certificate, and
// the lock is persisted before a commit vote can leave the process.
//
// This is a per-height adaptation of Basic HotStuff (Algorithm 2, sections
// 4.1-4.2 of https://arxiv.org/abs/1803.05069), not the chained variant. Prepare,
// precommit and commit have different signed statements; every statement also
// binds its round. Prepare/precommit bind the proposal's validation metadata.
// A replica votes for a new prepare only when it matches its locked value or
// carries a strictly higher prepared QC. An honest leader selects the highest
// prepared QC reported by a new-view quorum. Round certificates additionally
// prevent a single peer from forcing a remote round transition.
//
// The fault bound is f=floor((n-1)/3), with q=CalcThreshold(n); 2*q-n>f and
// q<=n-f. Stable local storage and non-rollback of the signing journal are part
// of the validator's fault model. Recovery verifies stored certificates before
// allowing signing; an ambiguous storage failure disables further signing.

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"errors"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/crypto/bls"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/rlp"
)

const (
	pqFinalityVersion = 1
	pqRoundPhase      = 0
	pqPreparePhase    = 1
	pqPreCommitPhase  = 2
	pqCommitPhase     = 3
	// RNET has a 10 MiB packet limit. Reserve space for its protobuf framing.
	maxPQFinalityWire  = 10*1024*1024 - 4096
	maxPQFinalityQC    = types.MaxSignInfoSignatureSize + 256
	maxPQFinalityDisk  = 2*maxPQFinalityWire + maxPQFinalityQC
	pqMessageContext   = "CPH-HS-MESSAGE-v1"
	pqRoundContext     = "CPH-HS-ROUND-v1"
	pqPrepareContext   = "CPH-HS-PREPARE-VOTE-v1"
	pqPreCommitContext = "CPH-HS-PRECOMMIT-VOTE-v1"
)

var (
	ErrFinalityStorage      = errors.New("PQ finality durable storage is unavailable")
	ErrFinalityRollback     = errors.New("PQ finality journal is ahead of or conflicts with the canonical chain")
	ErrFinalityRound        = errors.New("invalid PQ finality round")
	ErrFinalityEquivocation = errors.New("refusing a conflicting PQ finality vote")
)

// PQFinalityApplication supplies a deterministic leader schedule and a durable
// per-validator journal. Save must reach stable storage before returning nil.
// A database write that can be lost on power failure is not sufficient.
type PQFinalityApplication interface {
	PQFinalityView(height, round uint64) (state []byte, leaderID string, err error)
	LoadPQFinalityState(identity []byte) ([]byte, error)
	SavePQFinalityState(identity, state []byte) error
}

type pqFinalitySyncApplication interface {
	RequestPQFinalitySync()
}

// A decided certificate may be replayed without signing again. Keep only a
// small height window and snapshot identities before a KeyBlock changes them.
type pqFinalizedRecovery struct {
	state      *pqFinalityState
	decide     *HotstuffMessage
	members    map[string]string
	lastReplay map[string]time.Time
}

type pqFinalityWire struct {
	Version   uint64
	Round     uint64
	Value     common.Hash
	Proposal  []byte
	Origin    []byte
	Extra     []byte
	Candidate []byte
	Justify   []byte
	Prepared  []byte
	RoundQC   []byte
	BLS       []byte
	PQ        []byte
	RoundBLS  []byte
	RoundPQ   []byte
}

type pqFinalityCertificate struct {
	Phase   uint64
	Round   uint64
	Value   common.Hash
	Binding common.Hash
	BLS     []byte
	PQ      []byte
	Mask    []byte
}

type pqPreparedValue struct {
	Certificate []byte
	Proposal    []byte
	Origin      []byte
	Extra       []byte
}

type pqFinalityRecord struct {
	Version        uint64
	Height         uint64
	Round          uint64
	Base           []byte
	Votes          [3]common.Hash
	VoteBindings   [2]common.Hash
	Prepared       pqPreparedValue
	Locked         []byte
	LockedProposal []byte
}

type pqFinalityRound struct {
	number   uint64
	proposal *pqFinalityWire
	roundQC  []byte
	prepared []byte
	votes    [3]map[int]*VoteInfo
	last     *HotstuffMessage
	lastSent time.Time
}

type pqNewViewReport struct {
	round     uint64
	vote      *VoteInfo
	candidate []byte
}

type pqFinalityProofJob struct {
	wire     *pqFinalityWire
	qc       *pqFinalityCertificate
	cancel   context.CancelFunc
	done     chan starkQCResult
	deadline time.Time
}

type pqFinalityState struct {
	identity    []byte
	record      pqFinalityRecord
	group       []*bls.PublicKey
	committee   *PQVoteCommittee
	app         PQFinalityApplication
	round       *pqFinalityRound
	reports     map[int]pqNewViewReport
	deadline    time.Time
	lastNewView time.Time
	newView     *HotstuffMessage
	job         *pqFinalityProofJob
	validated   map[common.Hash]struct{}
	highQC      *pqPreparedValue
	storageErr  error
}

func finalityContext(phase uint64) string {
	switch phase {
	case pqRoundPhase:
		return pqRoundContext
	case pqPreparePhase:
		return pqPrepareContext
	case pqPreCommitPhase:
		return pqPreCommitContext
	case pqCommitPhase:
		return PQVoteTContext
	default:
		return ""
	}
}

func finalityVoteState(phase, round uint64, value []byte) []byte {
	if phase == pqCommitPhase {
		return types.FinalityVoteState(round, value)
	}
	encoded, _ := rlp.EncodeToBytes([]interface{}{[]byte("CPH-HS-PHASE-v1"), phase, round, value})
	return encoded
}

func finalityProposalBinding(origin, extra []byte) common.Hash {
	return crypto.Keccak256Hash(finalityEncode([]interface{}{[]byte("CPH-HS-VALIDATION-v1"), origin, extra}))
}

func finalityBoundVoteState(phase, round uint64, value []byte, binding common.Hash) []byte {
	if phase == pqPreparePhase || phase == pqPreCommitPhase {
		return finalityEncode([]interface{}{[]byte("CPH-HS-PREPARED-v1"), phase, round, value, binding})
	}
	return finalityVoteState(phase, round, value)
}

func finalityRoundTimeout(round uint64) time.Duration {
	duration := params.PaceMakerTimeout
	for n := uint64(1); n < round; n++ {
		if duration > time.Duration(math.MaxInt64)/2 {
			return time.Duration(math.MaxInt64)
		}
		duration *= 2
	}
	return duration
}

func finalityEncode(value interface{}) []byte {
	encoded, _ := rlp.EncodeToBytes(value)
	return encoded
}

func decodeFinalityQC(data []byte) (*pqFinalityCertificate, error) {
	if len(data) == 0 || len(data) > maxPQFinalityQC {
		return nil, ErrInvalidPQQC
	}
	var qc pqFinalityCertificate
	if rlp.DecodeBytes(data, &qc) != nil || qc.Phase > pqCommitPhase || qc.Round == 0 || qc.Value == (common.Hash{}) ||
		len(qc.BLS) > blsSignatureSize || len(qc.Mask) > (maxDualQCSigners+7)/8 || pqQCCount(qc.PQ) == 0 {
		return nil, ErrInvalidPQQC
	}
	return &qc, nil
}

func decodeFinalityWire(data []byte) (*pqFinalityWire, error) {
	if len(data) == 0 || len(data) > maxPQFinalityWire {
		return nil, ErrInvalidProposal
	}
	var wire pqFinalityWire
	if rlp.DecodeBytes(data, &wire) != nil || wire.Version != pqFinalityVersion || wire.Round == 0 ||
		len(wire.Origin) > 1024 || len(wire.Extra) > 1024*1024 || len(wire.Candidate) > 64*1024 ||
		len(wire.Justify) > types.MaxSTARKQCSize+maxPQFinalityQC || len(wire.Prepared) > maxPQFinalityQC || len(wire.RoundQC) > maxPQFinalityQC ||
		len(wire.BLS) > blsSignatureSize || len(wire.RoundBLS) > blsSignatureSize ||
		len(wire.PQ) > mldsa.MLDSA44SignatureSize || len(wire.RoundPQ) > mldsa.MLDSA44SignatureSize {
		return nil, ErrInvalidProposal
	}
	return &wire, nil
}

func (hsm *HotstuffProtocolManager) ensurePQFinality() (*pqFinalityState, error) {
	height := hsm.app.CurrentN()
	if !hsm.requiresPQ(height) {
		return nil, ErrInvalidProposal
	}
	app, ok := hsm.app.(PQFinalityApplication)
	if !ok {
		return nil, ErrFinalityStorage
	}
	base, _, err := app.PQFinalityView(height, 1)
	if err != nil {
		return nil, err
	}
	group := hsm.app.GetPublicKey()
	if len(group) < 2 || len(group) > maxDualQCSigners {
		return nil, types.ErrInvalidCommittee
	}
	var identity []byte
	if hsm.publicKey != nil {
		identity = hsm.publicKey.Serialize()
	}
	s := hsm.pqFinality
	if s != nil && s.record.Height == height && bytes.Equal(s.identity, identity) {
		if s.storageErr != nil {
			return nil, s.storageErr
		}
		if !bytes.Equal(s.record.Base, base) {
			return nil, ErrFinalityRollback
		}
		return s, nil
	}
	if s != nil && s.job != nil {
		s.job.cancel()
	}
	s = &pqFinalityState{identity: bytes.Clone(identity), app: app, group: group, reports: make(map[int]pqNewViewReport), validated: make(map[common.Hash]struct{})}
	s.committee = hsm.pqCommitteeForView(&View{number: height, currentState: base})
	if s.committee == nil {
		return nil, types.ErrInvalidCommittee
	}
	if len(identity) != 0 {
		data, err := app.LoadPQFinalityState(identity)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrFinalityStorage, err)
		}
		if len(data) > maxPQFinalityDisk {
			return nil, ErrFinalityStorage
		}
		if len(data) != 0 && rlp.DecodeBytes(data, &s.record) != nil {
			return nil, ErrFinalityStorage
		}
	}
	if s.record.Height > height {
		return nil, ErrFinalityRollback
	}
	if s.record.Height == height {
		if s.record.Version != pqFinalityVersion || s.record.Round == 0 || !bytes.Equal(s.record.Base, base) {
			return nil, ErrFinalityRollback
		}
		if err := hsm.validateFinalityRecord(s); err != nil {
			return nil, err
		}
	} else {
		s.record = pqFinalityRecord{Version: pqFinalityVersion, Height: height, Round: 1, Base: bytes.Clone(base)}
		if len(identity) != 0 {
			if err := hsm.persistFinality(s, s.record); err != nil {
				return nil, err
			}
		}
	}
	s.deadline = time.Now().Add(finalityRoundTimeout(s.record.Round))
	s.round = newPQFinalityRound(s.record.Round)
	hsm.pqFinality = s
	return s, nil
}

func newPQFinalityRound(round uint64) *pqFinalityRound {
	r := &pqFinalityRound{number: round}
	for i := range r.votes {
		r.votes[i] = make(map[int]*VoteInfo)
	}
	return r
}

func (hsm *HotstuffProtocolManager) validateFinalityRecord(s *pqFinalityState) error {
	var prepared *pqFinalityCertificate
	var err error
	if len(s.record.Prepared.Certificate) != 0 {
		prepared, err = decodeFinalityQC(s.record.Prepared.Certificate)
		if err != nil || prepared.Phase != pqPreparePhase || prepared.Round > s.record.Round ||
			prepared.Binding != finalityProposalBinding(s.record.Prepared.Origin, s.record.Prepared.Extra) ||
			!hsm.verifyFinalityQC(s, prepared, s.record.Prepared.Proposal) {
			return ErrFinalityStorage
		}
		if err := hsm.validateFinalityProposal(s, &pqFinalityWire{Proposal: s.record.Prepared.Proposal, Origin: s.record.Prepared.Origin, Extra: s.record.Prepared.Extra, Value: prepared.Value}); err != nil {
			return err
		}
	}
	if len(s.record.Locked) != 0 {
		locked, err := decodeFinalityQC(s.record.Locked)
		if err != nil || locked.Phase != pqPreCommitPhase || locked.Round > s.record.Round || prepared == nil || prepared.Round < locked.Round {
			return ErrFinalityStorage
		}
		if !hsm.verifyFinalityQC(s, locked, s.record.LockedProposal) {
			return ErrFinalityStorage
		}
		if prepared.Round == locked.Round && (prepared.Value != locked.Value || prepared.Binding != locked.Binding) {
			return ErrFinalityStorage
		}
		if vote := s.record.Votes[pqCommitPhase-1]; vote != (common.Hash{}) && (locked.Round != s.record.Round || locked.Value != vote) {
			return ErrFinalityStorage
		}
	} else if s.record.Votes[pqCommitPhase-1] != (common.Hash{}) {
		return ErrFinalityStorage
	}
	if vote := s.record.Votes[pqPreCommitPhase-1]; vote != (common.Hash{}) && (prepared == nil || prepared.Round != s.record.Round || prepared.Value != vote || prepared.Binding != s.record.VoteBindings[pqPreCommitPhase-1]) {
		return ErrFinalityStorage
	}
	for i, binding := range s.record.VoteBindings {
		if (binding == (common.Hash{})) != (s.record.Votes[i] == (common.Hash{})) {
			return ErrFinalityStorage
		}
	}
	return nil
}

func (hsm *HotstuffProtocolManager) persistFinality(s *pqFinalityState, record pqFinalityRecord) error {
	if len(s.identity) == 0 {
		return ErrFinalityStorage
	}
	data, err := rlp.EncodeToBytes(record)
	if err != nil || len(data) > maxPQFinalityDisk {
		return ErrFinalityStorage
	}
	if err := s.app.SavePQFinalityState(s.identity, data); err != nil {
		// A failed fsync after rename has an uncertain persistence outcome.
		// Never continue signing from the older in-memory record in that case.
		s.storageErr = fmt.Errorf("%w: %v", ErrFinalityStorage, err)
		return s.storageErr
	}
	s.record = record
	return nil
}

func (hsm *HotstuffProtocolManager) advanceFinalityRound(s *pqFinalityState, round uint64) error {
	if round <= s.record.Round {
		return nil
	}
	record := s.record
	record.Round, record.Votes = round, [3]common.Hash{}
	record.VoteBindings = [2]common.Hash{}
	if err := hsm.persistFinality(s, record); err != nil {
		return err
	}
	if s.job != nil {
		s.job.cancel()
		s.job = nil
	}
	s.round = newPQFinalityRound(round)
	s.newView = nil
	s.deadline = time.Now().Add(finalityRoundTimeout(round))
	return nil
}

func (hsm *HotstuffProtocolManager) finalityMember(s *pqFinalityState, msg *HotstuffMessage) (int, *bls.PublicKey, error) {
	public := bls.GetPublicKey(msg.PubKey)
	if public == nil || !bytes.Equal(public.Serialize(), msg.PubKey) || msg.Id == "" || hsm.app.ReplicaID(public) != msg.Id {
		return -1, nil, ErrInvalidReplica
	}
	for i, member := range s.group {
		if member != nil && bytes.Equal(member.Serialize(), msg.PubKey) {
			return i, public, nil
		}
	}
	return -1, nil, ErrInvalidReplica
}

func (hsm *HotstuffProtocolManager) finalitySign(s *pqFinalityState, state []byte, context string) ([]byte, []byte, error) {
	if s.storageErr != nil {
		return nil, nil, s.storageErr
	}
	if hsm.publicKey == nil || hsm.pqSigningKey == nil || !bytes.Equal(s.committee.PublicKeys[string(s.identity)], hsm.pqSigningKey.PublicKey().Bytes()) {
		return nil, nil, ErrInvalidPQVote
	}
	var classical []byte
	if !hsm.pqOnly(s.record.Height) {
		if hsm.secretKey == nil {
			return nil, nil, ErrInvalidPublicKey
		}
		classical = hsm.SignHash(state)
		if len(classical) != blsSignatureSize {
			return nil, nil, ErrInvalidPublicKey
		}
	}
	digest := s.committee.Domain.Digest(s.record.Height, state)
	quantum, err := hsm.pqSigningKey.SignDeterministic(digest[:], &mldsa.Options{Context: context})
	return classical, quantum, err
}

func (hsm *HotstuffProtocolManager) finalityVerifySignature(s *pqFinalityState, public *bls.PublicKey, state, classical, quantum []byte, context string) bool {
	if len(quantum) != mldsa.MLDSA44SignatureSize {
		return false
	}
	if hsm.pqOnly(s.record.Height) {
		if len(classical) != 0 {
			return false
		}
	} else {
		var signature bls.Sign
		if len(classical) != blsSignatureSize || signature.Deserialize(classical) != nil || !bytes.Equal(signature.Serialize(), classical) || !signature.VerifyHash(public, crypto.Keccak256(state)) {
			return false
		}
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA44(), s.committee.PublicKeys[string(public.Serialize())])
	digest := s.committee.Domain.Digest(s.record.Height, state)
	return err == nil && mldsa.Verify(key, digest[:], quantum, &mldsa.Options{Context: context}) == nil
}

func finalityMessageState(msg *HotstuffMessage, wire *pqFinalityWire) []byte {
	copy := *wire
	copy.BLS, copy.PQ = nil, nil
	return finalityEncode([]interface{}{[]byte("CPH-HS-MESSAGE-v1"), msg.Code, msg.Number, msg.Id, msg.PubKey, copy})
}

func (hsm *HotstuffProtocolManager) finalityMessage(s *pqFinalityState, code uint32, wire *pqFinalityWire, authenticate bool) (*HotstuffMessage, error) {
	msg := hsm.newMsg(code, s.record.Height, common.Hash{}, nil, nil, nil)
	wire.Version = pqFinalityVersion
	view, _, err := s.app.PQFinalityView(s.record.Height, wire.Round)
	if err != nil {
		return nil, err
	}
	msg.ViewId = crypto.Keccak256Hash([]byte("CPH-PQ-VIEW-v1"), finalityVoteState(pqRoundPhase, wire.Round, view))
	if authenticate {
		wire.BLS, wire.PQ, err = hsm.finalitySign(s, finalityMessageState(msg, wire), pqMessageContext)
		if err != nil {
			return nil, err
		}
	}
	data, err := rlp.EncodeToBytes(wire)
	if err != nil || len(data) > maxPQFinalityWire {
		return nil, ErrInvalidProposal
	}
	msg.Finality = &data
	return msg, nil
}

func (hsm *HotstuffProtocolManager) verifyFinalityQC(s *pqFinalityState, qc *pqFinalityCertificate, proposal []byte) bool {
	if qc == nil || qc.Value != crypto.Keccak256Hash(proposal) || finalityContext(qc.Phase) == "" {
		return false
	}
	if (qc.Phase == pqPreparePhase || qc.Phase == pqPreCommitPhase) != (qc.Binding != (common.Hash{})) {
		return false
	}
	state := finalityBoundVoteState(qc.Phase, qc.Round, proposal, qc.Binding)
	if hsm.pqOnly(s.record.Height) {
		return len(qc.BLS) == 0 && VerifyPQOnlyQC(qc.PQ, qc.Mask, state, s.group, s.committee, s.record.Height, finalityContext(qc.Phase))
	}
	return VerifyDualQC(qc.BLS, qc.PQ, qc.Mask, state, s.group, s.committee, s.record.Height, finalityContext(qc.Phase))
}

func (hsm *HotstuffProtocolManager) verifyFinalityPreparedQC(s *pqFinalityState, qc *pqFinalityCertificate, wire *pqFinalityWire) bool {
	return qc != nil && qc.Binding == finalityProposalBinding(wire.Origin, wire.Extra) && hsm.verifyFinalityQC(s, qc, wire.Proposal)
}

func (hsm *HotstuffProtocolManager) finalityQC(s *pqFinalityState, phase, round uint64, value []byte, votes map[int]*VoteInfo, binding common.Hash) (*pqFinalityCertificate, error) {
	if len(votes) < CalcThreshold(len(s.group)) {
		return nil, ErrInsufficientQC
	}
	indices := make([]int, 0, len(votes))
	for index := range votes {
		indices = append(indices, index)
	}
	sort.Ints(indices)
	selected := make([]*VoteInfo, 0, len(indices))
	for _, index := range indices {
		selected = append(selected, votes[index])
	}
	view := &View{number: s.record.Height, groupPublicKey: s.group, qc: make(map[string]*QC)}
	if err := hsm.aggregateQC(view, "finality", selected); err != nil {
		return nil, err
	}
	aggregate := view.qc["finality"]
	qc := &pqFinalityCertificate{Phase: phase, Round: round, Value: crypto.Keccak256Hash(value), Binding: binding, Mask: aggregate.mask, PQ: aggregate.encodePQQC(false)}
	if aggregate.tSign != nil {
		qc.BLS = aggregate.tSign.Serialize()
	}
	if !hsm.verifyFinalityQC(s, qc, value) {
		return nil, ErrInvalidPQQC
	}
	return qc, nil
}

func (hsm *HotstuffProtocolManager) finalityVoteInfo(s *pqFinalityState, index int, public *bls.PublicKey, state, classical, quantum []byte, context string) (*VoteInfo, error) {
	if !hsm.finalityVerifySignature(s, public, state, classical, quantum, context) {
		return nil, ErrInvalidPQVote
	}
	vote := &VoteInfo{Index: index, PubKey: public, pqVote: &PqVote{Ver: pqVoteVersion, Param: pqVoteMLDSA44, TSig: bytes.Clone(quantum)}}
	if len(classical) != 0 {
		if vote.TSign.Deserialize(classical) != nil {
			return nil, ErrInvalidPQVote
		}
		vote.ValidTSign = true
	}
	return vote, nil
}

func (hsm *HotstuffProtocolManager) validateFinalityProposal(s *pqFinalityState, wire *pqFinalityWire) error {
	if len(wire.Proposal) == 0 || len(wire.Origin) == 0 || wire.Value != crypto.Keccak256Hash(wire.Proposal) {
		return ErrInvalidProposal
	}
	key := crypto.Keccak256Hash(finalityEncode([]interface{}{wire.Proposal, wire.Origin, wire.Extra}))
	if _, ok := s.validated[key]; ok {
		return nil
	}
	if err := hsm.app.CheckView(wire.Origin); err != nil {
		return err
	}
	if err := hsm.app.OnPropose(wire.Proposal, wire.Extra, wire.Origin); err != nil {
		return err
	}
	if len(s.validated) >= 8 {
		s.validated = make(map[common.Hash]struct{})
	}
	s.validated[key] = struct{}{}
	return nil
}

func (hsm *HotstuffProtocolManager) savePrepared(s *pqFinalityState, wire *pqFinalityWire, qc *pqFinalityCertificate) error {
	if len(s.record.Prepared.Certificate) != 0 {
		old, err := decodeFinalityQC(s.record.Prepared.Certificate)
		if err != nil {
			return ErrFinalityStorage
		}
		if old.Round > qc.Round {
			return nil
		}
		if old.Round == qc.Round {
			if old.Value != qc.Value || old.Binding != qc.Binding {
				return ErrFinalityEquivocation
			}
			return nil
		}
	}
	record := s.record
	record.Prepared = pqPreparedValue{Certificate: finalityEncode(qc), Proposal: bytes.Clone(wire.Proposal), Origin: bytes.Clone(wire.Origin), Extra: bytes.Clone(wire.Extra)}
	return hsm.persistFinality(s, record)
}

func (hsm *HotstuffProtocolManager) sendFinalityNewView(s *pqFinalityState) error {
	if hsm.publicKey == nil || hsm.pqSigningKey == nil {
		return ErrInvalidPQVote
	}
	if s.newView == nil {
		wire := &pqFinalityWire{Round: s.record.Round, Justify: bytes.Clone(s.record.Prepared.Certificate), Candidate: bytes.Clone(hsm.app.GetExtra())}
		if len(wire.Candidate) > 64*1024 {
			return ErrInvalidProposal
		}
		if len(wire.Justify) != 0 {
			qc, err := decodeFinalityQC(wire.Justify)
			if err != nil {
				return ErrFinalityRound
			}
			if qc.Round >= wire.Round {
				return nil // Already participating in this round's voting phases.
			}
			wire.Value, wire.Proposal, wire.Origin, wire.Extra = qc.Value, bytes.Clone(s.record.Prepared.Proposal), bytes.Clone(s.record.Prepared.Origin), bytes.Clone(s.record.Prepared.Extra)
		}
		view, _, err := s.app.PQFinalityView(s.record.Height, wire.Round)
		if err != nil {
			return err
		}
		wire.RoundBLS, wire.RoundPQ, err = hsm.finalitySign(s, finalityVoteState(pqRoundPhase, wire.Round, view), pqRoundContext)
		if err != nil {
			return err
		}
		s.newView, err = hsm.finalityMessage(s, MsgNewView, wire, true)
		if err != nil {
			return err
		}
	}
	_, leader, err := s.app.PQFinalityView(s.record.Height, s.record.Round)
	if err != nil {
		return err
	}
	s.lastNewView = time.Now()
	return hsm.app.Write(leader, s.newView)
}

func (hsm *HotstuffProtocolManager) handleFinalityNewView(s *pqFinalityState, msg *HotstuffMessage, wire *pqFinalityWire, index int, public *bls.PublicKey) error {
	view, leader, err := s.app.PQFinalityView(s.record.Height, wire.Round)
	if err != nil {
		return err
	}
	if leader != hsm.app.Self() || wire.Round < s.record.Round {
		return ErrFinalityRound
	}
	if !hsm.finalityVerifySignature(s, public, finalityMessageState(msg, wire), wire.BLS, wire.PQ, pqMessageContext) {
		return ErrInvalidPQVote
	}
	if len(wire.Prepared)+len(wire.RoundQC) != 0 {
		return ErrInvalidHighQC
	}
	vote, err := hsm.finalityVoteInfo(s, index, public, finalityVoteState(pqRoundPhase, wire.Round, view), wire.RoundBLS, wire.RoundPQ, pqRoundContext)
	if err != nil {
		return err
	}
	if len(wire.Justify) != 0 {
		qc, err := decodeFinalityQC(wire.Justify)
		if err != nil || qc.Phase != pqPreparePhase || qc.Round >= wire.Round || !hsm.verifyFinalityPreparedQC(s, qc, wire) {
			return ErrInvalidHighQC
		}
		if err := hsm.validateFinalityProposal(s, wire); err != nil {
			return err
		}
		// Save only after entering a quorum-established round below. Remember
		// the highest validated value in the leader's bounded round state.
		if s.highQC == nil || preparedValueRound(s.highQC) < qc.Round {
			s.highQC = &pqPreparedValue{Certificate: bytes.Clone(wire.Justify), Proposal: bytes.Clone(wire.Proposal), Origin: bytes.Clone(wire.Origin), Extra: bytes.Clone(wire.Extra)}
		}
	} else if len(wire.Proposal) != 0 || len(wire.Origin) != 0 || len(wire.Extra) != 0 || wire.Value != (common.Hash{}) {
		return ErrInvalidHighQC
	}
	if old, ok := s.reports[index]; ok && old.round > wire.Round {
		return ErrFinalityRound
	}
	s.reports[index] = pqNewViewReport{round: wire.Round, vote: vote, candidate: bytes.Clone(wire.Candidate)}
	votes := make(map[int]*VoteInfo)
	for member, report := range s.reports {
		if report.round == wire.Round {
			votes[member] = report.vote
		}
	}
	if len(votes) < CalcThreshold(len(s.group)) {
		return nil
	}
	if s.round.number == wire.Round && s.round.last != nil {
		return hsm.app.Write(msg.Id, s.round.last)
	}
	roundQC, err := hsm.finalityQC(s, pqRoundPhase, wire.Round, view, votes, common.Hash{})
	if err != nil {
		return err
	}
	high := s.highQC
	if err := hsm.advanceFinalityRound(s, wire.Round); err != nil {
		return err
	}
	s.round.roundQC = finalityEncode(roundQC)
	if high != nil && len(high.Certificate) != 0 {
		qc, _ := decodeFinalityQC(high.Certificate)
		if qc != nil && qc.Round < wire.Round {
			value := &pqFinalityWire{Proposal: high.Proposal, Origin: high.Origin, Extra: high.Extra, Value: qc.Value}
			if err := hsm.savePrepared(s, value, qc); err != nil {
				return err
			}
		}
	}
	return hsm.proposeFinality(s)
}

func preparedValueRound(value *pqPreparedValue) uint64 {
	qc, err := decodeFinalityQC(value.Certificate)
	if err != nil {
		return 0
	}
	return qc.Round
}

func (hsm *HotstuffProtocolManager) proposeFinality(s *pqFinalityState) error {
	if len(s.round.roundQC) == 0 || s.round.last != nil {
		return nil
	}
	view, leader, err := s.app.PQFinalityView(s.record.Height, s.record.Round)
	if err != nil {
		return err
	}
	if leader != hsm.app.Self() {
		return ErrPrepareBadLeader
	}
	wire := &pqFinalityWire{Round: s.record.Round, RoundQC: bytes.Clone(s.round.roundQC)}
	if len(s.record.Prepared.Certificate) != 0 {
		qc, err := decodeFinalityQC(s.record.Prepared.Certificate)
		if err != nil || qc.Round >= wire.Round {
			return ErrFinalityRound
		}
		wire.Justify, wire.Proposal, wire.Origin, wire.Extra, wire.Value = bytes.Clone(s.record.Prepared.Certificate), bytes.Clone(s.record.Prepared.Proposal), bytes.Clone(s.record.Prepared.Origin), bytes.Clone(s.record.Prepared.Extra), qc.Value
	} else {
		var candidates [][]byte
		for index := range s.group {
			if report, ok := s.reports[index]; ok && report.round == s.record.Round && len(report.candidate) != 0 {
				candidates = append(candidates, report.candidate)
			}
		}
		if err := hsm.app.OnNewView(view, candidates); err != nil {
			return err
		}
		err, key, proposal, extra := hsm.app.Propose()
		if err != nil {
			return err
		}
		if len(key) != 0 || len(proposal) == 0 {
			return ErrInvalidProposal
		}
		wire.Proposal, wire.Origin, wire.Extra = proposal, view, extra
		wire.Value = crypto.Keccak256Hash(proposal)
	}
	if err := hsm.validateFinalityProposal(s, wire); err != nil {
		return err
	}
	s.round.proposal = wire
	return hsm.broadcastFinality(s, MsgPrepare, wire)
}

func (hsm *HotstuffProtocolManager) broadcastFinality(s *pqFinalityState, code uint32, wire *pqFinalityWire) error {
	copy := *wire
	copy.BLS, copy.PQ, copy.RoundBLS, copy.RoundPQ = nil, nil, nil, nil
	msg, err := hsm.finalityMessage(s, code, &copy, true)
	if err != nil {
		return err
	}
	s.round.last, s.round.lastSent = msg, time.Now()
	return broadcastError(hsm.app.Broadcast(msg))
}

func (hsm *HotstuffProtocolManager) sendFinalityVote(s *pqFinalityState, wire *pqFinalityWire, phase uint64) error {
	if wire.Round != s.record.Round || phase < pqPreparePhase || phase > pqCommitPhase {
		return ErrFinalityRound
	}
	record := s.record
	previous := record.Votes[phase-1]
	binding := common.Hash{}
	if phase != pqCommitPhase {
		binding = finalityProposalBinding(wire.Origin, wire.Extra)
	}
	if previous != (common.Hash{}) && (previous != wire.Value || (phase != pqCommitPhase && record.VoteBindings[phase-1] != binding)) {
		return ErrFinalityEquivocation
	}
	if previous == (common.Hash{}) {
		record.Votes[phase-1] = wire.Value
		if phase != pqCommitPhase {
			record.VoteBindings[phase-1] = binding
		}
		if err := hsm.persistFinality(s, record); err != nil {
			return err
		}
	}
	vote := &pqFinalityWire{Round: wire.Round, Value: wire.Value}
	var err error
	vote.BLS, vote.PQ, err = hsm.finalitySign(s, finalityBoundVoteState(phase, wire.Round, wire.Proposal, binding), finalityContext(phase))
	if err != nil {
		return err
	}
	code := MsgVotePrepare
	if phase == pqPreCommitPhase {
		code = MsgVotePreCommit
	}
	if phase == pqCommitPhase {
		code = MsgVoteCommit
	}
	msg, err := hsm.finalityMessage(s, uint32(code), vote, false)
	if err != nil {
		return err
	}
	_, leader, err := s.app.PQFinalityView(s.record.Height, wire.Round)
	if err != nil {
		return err
	}
	return hsm.app.Write(leader, msg)
}

func (hsm *HotstuffProtocolManager) handleFinalityLeader(s *pqFinalityState, msg *HotstuffMessage, wire *pqFinalityWire, public *bls.PublicKey) error {
	view, leader, err := s.app.PQFinalityView(s.record.Height, wire.Round)
	if err != nil {
		return err
	}
	if msg.Id != leader || !hsm.finalityVerifySignature(s, public, finalityMessageState(msg, wire), wire.BLS, wire.PQ, pqMessageContext) {
		return ErrPrepareBadLeader
	}
	if len(wire.Candidate)+len(wire.RoundBLS)+len(wire.RoundPQ) != 0 {
		return ErrInvalidProposal
	}
	if msg.Code == MsgDecide {
		return hsm.applyFinalityDecide(s, msg, wire)
	}
	if wire.Round < s.record.Round {
		return ErrFinalityRound
	}
	roundQC, err := decodeFinalityQC(wire.RoundQC)
	if err != nil || roundQC.Phase != pqRoundPhase || roundQC.Round != wire.Round || !hsm.verifyFinalityQC(s, roundQC, view) {
		return ErrInvalidHighQC
	}

	// Verify the proof authorizing the exact proposal-validation inputs before
	// calling the application. Application validation may execute transactions
	// or populate a candidate-committee cache and is not a signature parser.
	var phaseQC, prepared *pqFinalityCertificate
	switch msg.Code {
	case MsgPrepare:
		if len(wire.Justify) == 0 {
			if !bytes.Equal(wire.Origin, view) {
				return ErrInvalidProposal
			}
		} else {
			phaseQC, err = decodeFinalityQC(wire.Justify)
			if err != nil || phaseQC.Phase != pqPreparePhase || phaseQC.Round >= wire.Round || !hsm.verifyFinalityPreparedQC(s, phaseQC, wire) {
				return ErrInvalidHighQC
			}
		}
		if len(s.record.Locked) != 0 {
			locked, err := decodeFinalityQC(s.record.Locked)
			if err != nil {
				return ErrFinalityStorage
			}
			if (wire.Value != locked.Value || finalityProposalBinding(wire.Origin, wire.Extra) != locked.Binding) && (phaseQC == nil || phaseQC.Round <= locked.Round) {
				return ErrFinalityEquivocation
			}
		}
	case MsgPreCommit:
		phaseQC, err = decodeFinalityQC(wire.Justify)
		if err != nil || phaseQC.Phase != pqPreparePhase || phaseQC.Round != wire.Round || !hsm.verifyFinalityPreparedQC(s, phaseQC, wire) {
			return ErrInvalidPrepareQC
		}
	case MsgCommit:
		phaseQC, err = decodeFinalityQC(wire.Justify)
		if err != nil || phaseQC.Phase != pqPreCommitPhase || phaseQC.Round != wire.Round || !hsm.verifyFinalityPreparedQC(s, phaseQC, wire) {
			return ErrInvalidPreCommitQC
		}
		prepared, err = decodeFinalityQC(wire.Prepared)
		if err != nil || prepared.Phase != pqPreparePhase || prepared.Round != wire.Round || !hsm.verifyFinalityPreparedQC(s, prepared, wire) {
			return ErrInvalidPrepareQC
		}
		if len(s.record.Locked) != 0 {
			locked, err := decodeFinalityQC(s.record.Locked)
			if err != nil || locked.Round > phaseQC.Round || (locked.Round == phaseQC.Round && (locked.Value != phaseQC.Value || locked.Binding != phaseQC.Binding)) {
				return ErrFinalityEquivocation
			}
		}
	default:
		return ErrUnhandledMsg
	}
	if err := hsm.validateFinalityProposal(s, wire); err != nil {
		return err
	}
	if err := hsm.advanceFinalityRound(s, wire.Round); err != nil {
		return err
	}
	s.round.roundQC = bytes.Clone(wire.RoundQC)
	s.round.proposal = wire
	switch msg.Code {
	case MsgPrepare:
		if phaseQC != nil {
			if err := hsm.savePrepared(s, wire, phaseQC); err != nil {
				return err
			}
		}
		return hsm.sendFinalityVote(s, wire, pqPreparePhase)
	case MsgPreCommit:
		if err := hsm.savePrepared(s, wire, phaseQC); err != nil {
			return err
		}
		s.round.prepared = bytes.Clone(wire.Justify)
		return hsm.sendFinalityVote(s, wire, pqPreCommitPhase)
	case MsgCommit:
		if err := hsm.savePrepared(s, wire, prepared); err != nil {
			return err
		}
		record := s.record
		record.Locked = bytes.Clone(wire.Justify)
		record.LockedProposal = bytes.Clone(wire.Proposal)
		if err := hsm.persistFinality(s, record); err != nil {
			return err
		}
		return hsm.sendFinalityVote(s, wire, pqCommitPhase)
	}
	return ErrUnhandledMsg
}

func (hsm *HotstuffProtocolManager) handleFinalityVote(s *pqFinalityState, msg *HotstuffMessage, wire *pqFinalityWire, index int, public *bls.PublicKey) error {
	_, leader, err := s.app.PQFinalityView(s.record.Height, wire.Round)
	if err != nil {
		return err
	}
	if leader != hsm.app.Self() || wire.Round != s.record.Round || s.round.proposal == nil || wire.Value != s.round.proposal.Value {
		return ErrFinalityRound
	}
	if len(wire.Proposal)+len(wire.Origin)+len(wire.Extra)+len(wire.Candidate)+len(wire.Justify)+len(wire.Prepared)+len(wire.RoundQC)+len(wire.RoundBLS)+len(wire.RoundPQ) != 0 {
		return ErrInvalidPQVote
	}
	phase := uint64(pqPreparePhase)
	if msg.Code == MsgVotePreCommit {
		phase = pqPreCommitPhase
	}
	if msg.Code == MsgVoteCommit {
		phase = pqCommitPhase
	}
	binding := common.Hash{}
	if phase != pqCommitPhase {
		binding = finalityProposalBinding(s.round.proposal.Origin, s.round.proposal.Extra)
	}
	state := finalityBoundVoteState(phase, wire.Round, s.round.proposal.Proposal, binding)
	vote, err := hsm.finalityVoteInfo(s, index, public, state, wire.BLS, wire.PQ, finalityContext(phase))
	if err != nil {
		return err
	}
	if phase == pqCommitPhase && s.job != nil {
		return nil // A quorum is already frozen into the proving job.
	}
	s.round.votes[phase-1][index] = vote
	if len(s.round.votes[phase-1]) < CalcThreshold(len(s.group)) {
		return nil
	}
	qc, err := hsm.finalityQC(s, phase, wire.Round, s.round.proposal.Proposal, s.round.votes[phase-1], binding)
	if err != nil {
		return err
	}
	if s.round.last != nil {
		expected := uint32(MsgPreCommit)
		if phase == pqPreCommitPhase {
			expected = MsgCommit
		}
		if phase == pqCommitPhase {
			expected = MsgDecide
		}
		if s.round.last.Code >= expected {
			return nil
		}
	}
	next := *s.round.proposal
	next.Justify = finalityEncode(qc)
	switch phase {
	case pqPreparePhase:
		s.round.prepared = bytes.Clone(next.Justify)
		return hsm.broadcastFinality(s, MsgPreCommit, &next)
	case pqPreCommitPhase:
		next.Prepared = bytes.Clone(s.round.prepared)
		return hsm.broadcastFinality(s, MsgCommit, &next)
	case pqCommitPhase:
		next.Prepared, next.RoundQC = bytes.Clone(s.round.prepared), nil
		if hsm.startFinalityProof(s, &next, qc) {
			return nil
		}
		return hsm.broadcastFinality(s, MsgDecide, &next)
	}
	return ErrUnhandledMsg
}

func (hsm *HotstuffProtocolManager) applyFinalityDecide(s *pqFinalityState, msg *HotstuffMessage, wire *pqFinalityWire) error {
	prepared, err := decodeFinalityQC(wire.Prepared)
	if err != nil || prepared.Phase != pqPreparePhase || prepared.Round != wire.Round || !hsm.verifyFinalityPreparedQC(s, prepared, wire) {
		return ErrInvalidPrepareQC
	}
	if err := hsm.validateFinalityProposal(s, wire); err != nil {
		return err
	}
	var qc pqFinalityCertificate
	if rlp.DecodeBytes(wire.Justify, &qc) != nil || qc.Phase != pqCommitPhase || qc.Round != wire.Round || qc.Value != wire.Value || qc.Binding != (common.Hash{}) {
		return ErrInvalidCommitQC
	}
	state := types.FinalityVoteState(wire.Round, wire.Proposal)
	valid := false
	if types.IsSTARKQC(qc.PQ) {
		app, ok := hsm.app.(starkQCApplication)
		if ok {
			verify := app.STARKQCVerifier(s.record.Height)
			if hsm.pqOnly(s.record.Height) {
				valid = len(qc.BLS) == 0 && VerifySTARKQC(qc.PQ, qc.Mask, state, s.group, s.committee, s.record.Height, verify)
			} else {
				valid = VerifyHybridSTARKQC(qc.BLS, qc.PQ, qc.Mask, state, s.group, s.committee, s.record.Height, verify)
			}
		}
	} else {
		valid = hsm.verifyFinalityQC(s, &qc, wire.Proposal)
	}
	if !valid {
		return ErrInvalidCommitQC
	}
	recovery := hsm.finalityRecoverySnapshot(s, msg)
	if err := hsm.app.OnViewDone(&SignedState{Round: wire.Round, State: bytes.Clone(wire.Proposal), Sign: bytes.Clone(qc.BLS), Mask: bytes.Clone(qc.Mask), PqQC: bytes.Clone(qc.PQ)}); err != nil {
		return err
	}
	if recovery != nil {
		if hsm.pqFinalized == nil {
			hsm.pqFinalized = make(map[uint64]*pqFinalizedRecovery)
		}
		hsm.pqFinalized[s.record.Height] = recovery
		hsm.pruneFinalityRecovery(hsm.app.CurrentN())
	}
	return nil
}

func (hsm *HotstuffProtocolManager) finalityRecoverySnapshot(s *pqFinalityState, msg *HotstuffMessage) *pqFinalizedRecovery {
	committee := &PQVoteCommittee{Domain: s.committee.Domain, PublicKeys: make(map[string][]byte)}
	members := make(map[string]string, len(s.group))
	for _, public := range s.group {
		if public == nil {
			return nil
		}
		identity := string(public.Serialize())
		id := hsm.app.ReplicaID(public)
		if id == "" {
			return nil
		}
		members[identity] = id
		committee.PublicKeys[identity] = bytes.Clone(s.committee.PublicKeys[identity])
	}
	return &pqFinalizedRecovery{
		state:  &pqFinalityState{record: pqFinalityRecord{Height: s.record.Height}, committee: committee},
		decide: cloneHotstuffMessage(msg), members: members, lastReplay: make(map[string]time.Time),
	}
}

func (hsm *HotstuffProtocolManager) pruneFinalityRecovery(current uint64) {
	for height := range hsm.pqFinalized {
		if height >= current || current-height > finalizedRecoveryNumberWindow {
			delete(hsm.pqFinalized, height)
		}
	}
}

func (hsm *HotstuffProtocolManager) recoverFinalityReplica(msg *HotstuffMessage, wire *pqFinalityWire) (bool, error) {
	hsm.pruneFinalityRecovery(hsm.app.CurrentN())
	cached := hsm.pqFinalized[msg.Number]
	if cached == nil || msg.Code != MsgNewView {
		return false, nil
	}
	public := bls.GetPublicKey(msg.PubKey)
	if public == nil || !bytes.Equal(public.Serialize(), msg.PubKey) || msg.Id == "" || cached.members[string(msg.PubKey)] != msg.Id {
		return true, ErrInvalidReplica
	}
	// This is only a request for an already finalized certificate, not a new
	// vote or round transition. The signed NewView authenticates the requester
	// against the old committee even after the local committee has changed.
	if !hsm.finalityVerifySignature(cached.state, public, finalityMessageState(msg, wire), wire.BLS, wire.PQ, pqMessageContext) {
		return true, ErrInvalidPQVote
	}
	if last := cached.lastReplay[msg.Id]; !last.IsZero() && time.Since(last) < pendingRetryInterval {
		return true, nil
	}
	if err := hsm.app.Write(msg.Id, cloneHotstuffMessage(cached.decide)); err != nil {
		return true, err
	}
	cached.lastReplay[msg.Id] = time.Now()
	return true, nil
}

func (hsm *HotstuffProtocolManager) startFinalityProof(s *pqFinalityState, wire *pqFinalityWire, qc *pqFinalityCertificate) bool {
	proverApp, ok := hsm.app.(starkQCProvingApplication)
	verifierApp, verifyOK := hsm.app.(starkQCApplication)
	if !ok || !verifyOK || s.job != nil {
		return false
	}
	prove, verify := proverApp.STARKQCProver(s.record.Height), verifierApp.STARKQCVerifier(s.record.Height)
	var verifyContext STARKQCContextVerifier
	if app, ok := hsm.app.(interface {
		STARKQCContextVerifier(uint64) STARKQCContextVerifier
	}); ok {
		verifyContext = app.STARKQCContextVerifier(s.record.Height)
	}
	deadline := s.deadline.Add(-starkQCFinalizeReserve)
	if prove == nil || verify == nil || !time.Now().Before(deadline) {
		return false
	}
	statement, err := newSTARKQCStatement(qc.Mask, types.FinalityVoteState(wire.Round, wire.Proposal), s.group, s.committee, s.record.Height)
	if err != nil || pqQCCount(qc.PQ) != len(statement.PublicKeys) {
		return false
	}
	statement.SignerMask = bytes.Clone(statement.SignerMask)
	for index := range statement.PublicKeys {
		statement.PublicKeys[index] = bytes.Clone(statement.PublicKeys[index])
	}
	signatures := bytes.Clone(qc.PQ[pqQCPrefixSize:])
	copyWire, copyQC := *wire, *qc
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	job := &pqFinalityProofJob{wire: &copyWire, qc: &copyQC, cancel: cancel, deadline: deadline, done: make(chan starkQCResult, 1)}
	s.job = job
	go func() {
		proof, err := prove(ctx, statement, signatures)
		var certificate []byte
		if err == nil {
			if verifyContext != nil {
				err = verifyContext(ctx, statement, proof)
			} else {
				err = verify(statement, proof)
			}
		}
		if err == nil {
			err = ctx.Err()
		}
		if err == nil {
			certificate, err = types.EncodeSTARKQC(proof)
		}
		job.done <- starkQCResult{certificate: certificate, err: err}
	}()
	return true
}

func (hsm *HotstuffProtocolManager) pollFinalityProof(s *pqFinalityState) error {
	job := s.job
	if job == nil {
		return nil
	}
	select {
	case result := <-job.done:
		if result.err == nil {
			job.qc.PQ = result.certificate
		}
	default:
		if time.Now().Before(job.deadline) {
			return nil
		}
	}
	job.cancel()
	s.job = nil
	job.wire.Justify = finalityEncode(job.qc)
	return hsm.broadcastFinality(s, MsgDecide, job.wire)
}

func (hsm *HotstuffProtocolManager) handlePQFinality(msg *HotstuffMessage) error {
	current := hsm.app.CurrentN()
	if msg.Code <= MsgDecide && msg.Number != current && msg.Finality != nil {
		wire, err := decodeFinalityWire(*msg.Finality)
		if err != nil {
			return err
		}
		if msg.Number < current {
			if recovered, err := hsm.recoverFinalityReplica(msg, wire); recovered {
				return err
			}
		} else if msg.Number-current <= pendingFutureNumberWindow {
			// The future committee cannot be authenticated before its canonical
			// parent is available. Ask the chain syncer to fetch it; do not vote,
			// advance rounds, or retain an unauthenticated proposal in memory.
			if app, ok := hsm.app.(pqFinalitySyncApplication); ok && time.Since(hsm.lastFinalitySync) >= pendingRetryInterval {
				hsm.lastFinalitySync = time.Now()
				app.RequestPQFinalitySync()
			}
			return ErrFutureState
		}
		return ErrViewIdNotMatch
	}
	s, err := hsm.ensurePQFinality()
	if err != nil {
		return err
	}
	if msg.Code == MsgTimer {
		if err := hsm.pollFinalityProof(s); err != nil {
			return err
		}
		if time.Now().After(s.deadline) {
			if s.record.Round == math.MaxUint64 {
				return ErrFinalityRound
			}
			if err := hsm.advanceFinalityRound(s, s.record.Round+1); err != nil {
				return err
			}
			return hsm.sendFinalityNewView(s)
		}
		if s.round.last != nil && time.Since(s.round.lastSent) >= pendingRetryInterval {
			s.round.lastSent = time.Now()
			return broadcastError(hsm.app.Broadcast(s.round.last))
		}
		if len(s.round.roundQC) != 0 && s.round.last == nil {
			return hsm.proposeFinality(s)
		}
		if time.Since(s.lastNewView) >= pendingRetryInterval {
			return hsm.sendFinalityNewView(s)
		}
		return nil
	}
	if msg.Code == MsgNextView {
		if s.record.Round == math.MaxUint64 {
			return ErrFinalityRound
		}
		if err := hsm.advanceFinalityRound(s, s.record.Round+1); err != nil {
			return err
		}
		return hsm.sendFinalityNewView(s)
	}
	if msg.Code == MsgStartNewView {
		return hsm.sendFinalityNewView(s)
	}
	if msg.Code == MsgTryPropose {
		return hsm.proposeFinality(s)
	}
	if msg.Code > MsgDecide || msg.Finality == nil || msg.Number != s.record.Height {
		return ErrViewIdNotMatch
	}
	if len(msg.DataA)+len(msg.DataB)+len(msg.DataC)+len(msg.DataD)+len(msg.DataE)+len(msg.DataF)+len(msg.LeaderSig)+len(msg.pqCertificate()) != 0 || msg.PqVote != nil {
		return ErrInvalidProposal
	}
	wire, err := decodeFinalityWire(*msg.Finality)
	if err != nil {
		return err
	}
	view, _, err := s.app.PQFinalityView(s.record.Height, wire.Round)
	if err != nil {
		return err
	}
	if msg.ViewId != crypto.Keccak256Hash([]byte("CPH-PQ-VIEW-v1"), finalityVoteState(pqRoundPhase, wire.Round, view)) {
		return ErrViewIdNotMatch
	}
	index, public, err := hsm.finalityMember(s, msg)
	if err != nil {
		return err
	}
	switch msg.Code {
	case MsgNewView:
		return hsm.handleFinalityNewView(s, msg, wire, index, public)
	case MsgPrepare, MsgPreCommit, MsgCommit, MsgDecide:
		return hsm.handleFinalityLeader(s, msg, wire, public)
	case MsgVotePrepare, MsgVotePreCommit, MsgVoteCommit:
		return hsm.handleFinalityVote(s, msg, wire, index, public)
	default:
		return ErrUnhandledMsg
	}
}
