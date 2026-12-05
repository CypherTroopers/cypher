package bftview

import (
	"bytes"
	"crypto/mldsa"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/crypto/bls"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/rlp"
)

const (
	memberPQPrefix     = "pq1:"
	proofPQPrefix      = "pq1p:"
	proofPQOnlyPrefix  = "pq2p:"
	batchPQPrefix      = "pq-reg1:"
	proofPQContext     = "CPH-VALIDATOR-POP-v1"
	proofPQOnlyContext = "CPH-VALIDATOR-POP-v2"

	blsPublicSize      = 64
	blsProofSize       = 32
	memberKeySize      = blsPublicSize + mldsa.MLDSA44PublicKeySize
	proofSize          = memberKeySize + blsProofSize + mldsa.MLDSA44SignatureSize
	proofPQOnlySize    = memberKeySize + mldsa.MLDSA44SignatureSize
	encodedProofSize   = len(proofPQPrefix) + 2*proofSize
	MaxPQRegistrations = 21
)

// PQKeyDomain separates registration proofs by transaction genesis and chain ID.
type PQKeyDomain struct {
	Genesis common.Hash
	ChainID *big.Int
}

func (d PQKeyDomain) digest(coinbase common.Address, keys []byte) (common.Hash, error) {
	return d.proofDigest(proofPQContext, coinbase, keys)
}

func (d PQKeyDomain) proofDigest(context string, coinbase common.Address, keys []byte) (common.Hash, error) {
	chainID, err := rlp.EncodeToBytes(d.ChainID)
	if err != nil {
		return common.Hash{}, err
	}
	return crypto.Keccak256Hash([]byte(context), d.Genesis[:], chainID, coinbase[:], keys), nil
}

func decodePQHex(data string, size int) ([]byte, error) {
	if len(data) != 2*size {
		return nil, errors.New("invalid PQ key encoding length")
	}
	raw, err := hex.DecodeString(data)
	if err != nil || hex.EncodeToString(raw) != data {
		return nil, errors.New("invalid canonical PQ key encoding")
	}
	return raw, nil
}

// ParseMemberKey decodes the canonical hybrid key or the historical hex BLS key.
func ParseMemberKey(key string) (blsKey, pqKey []byte, err error) {
	if raw, hybrid := strings.CutPrefix(key, memberPQPrefix); hybrid {
		data, err := decodePQHex(raw, memberKeySize)
		if err != nil {
			return nil, nil, err
		}
		return data[:blsPublicSize], data[blsPublicSize:], nil
	}
	if len(key) != 2*blsPublicSize {
		return nil, nil, errors.New("invalid BLS member key length")
	}
	data, err := hex.DecodeString(key)
	if err != nil {
		return nil, nil, errors.New("invalid BLS member key")
	}
	return data, nil, nil
}

func parsePQProof(proof string) ([]byte, error) {
	raw, ok := strings.CutPrefix(proof, proofPQPrefix)
	if !ok {
		return nil, errors.New("missing versioned PQ key proof")
	}
	return decodePQHex(raw, proofSize)
}

// CreatePQKeyProof proves possession of both keys, and authorizes their binding
// to this validator coinbase on the specified chain.
func CreatePQKeyProof(domain PQKeyDomain, coinbase common.Address, blsKey *bls.SecretKey, pqKey *mldsa.PrivateKey) (string, error) {
	if blsKey == nil || pqKey == nil {
		return "", errors.New("missing private key for validator proof")
	}
	blsPublic := blsKey.GetPublicKey().Serialize()
	pqPublic := pqKey.PublicKey()
	if len(blsPublic) != blsPublicSize || pqPublic.Parameters() != mldsa.MLDSA44() {
		return "", errors.New("invalid validator proof key parameters")
	}
	record := append(blsPublic, pqPublic.Bytes()...)
	digest, err := domain.digest(coinbase, record)
	if err != nil {
		return "", err
	}
	sig := blsKey.SignHash(digest[:])
	if sig == nil || len(sig.Serialize()) != blsProofSize {
		return "", errors.New("could not sign BLS key binding")
	}
	pqSig, err := pqKey.SignDeterministic(digest[:], &mldsa.Options{Context: proofPQContext})
	if err != nil {
		return "", err
	}
	record = append(record, sig.Serialize()...)
	record = append(record, pqSig...)
	return proofPQPrefix + hex.EncodeToString(record), nil
}

// CreatePQOnlyCandidateProof binds an ML-DSA credential to the candidate's
// roster identifier. The parent committee rejects identifiers already in use.
func CreatePQOnlyCandidateProof(domain PQKeyDomain, coinbase common.Address, identity []byte, pqKey *mldsa.PrivateKey) (string, error) {
	if rosterIdentity(identity) == nil || pqKey == nil || pqKey.PublicKey().Parameters() != mldsa.MLDSA44() {
		return "", errors.New("invalid validator proof key parameters")
	}
	record := make([]byte, 0, proofPQOnlySize)
	record = append(record, identity...)
	record = append(record, pqKey.PublicKey().Bytes()...)
	digest, err := domain.proofDigest(proofPQOnlyContext, coinbase, record)
	if err != nil {
		return "", err
	}
	sig, err := pqKey.SignDeterministic(digest[:], &mldsa.Options{Context: proofPQOnlyContext})
	if err != nil {
		return "", err
	}
	return proofPQOnlyPrefix + hex.EncodeToString(append(record, sig...)), nil
}

func rosterIdentity(encoded []byte) *bls.PublicKey {
	if len(encoded) != blsPublicSize {
		return nil
	}
	key := bls.GetPublicKey(encoded)
	var zeroKey bls.PublicKey
	if key == nil || key.IsEqual(&zeroKey) || !bytes.Equal(key.Serialize(), encoded) {
		return nil
	}
	return key
}

func (d PQKeyDomain) verifyProof(record []byte, coinbase string) error {
	if !common.IsHexAddress(coinbase) {
		return errors.New("invalid coinbase for PQ key proof")
	}
	blsPublic := rosterIdentity(record[:blsPublicSize])
	if blsPublic == nil {
		return errors.New("invalid BLS key in PQ key proof")
	}
	blsProof := record[memberKeySize : memberKeySize+blsProofSize]
	digest, err := d.digest(common.HexToAddress(coinbase), record[:memberKeySize])
	if err != nil {
		return err
	}
	var sig, zeroSig bls.Sign
	if sig.Deserialize(blsProof) != nil || sig.IsEqual(&zeroSig) ||
		!bytes.Equal(sig.Serialize(), blsProof) || !sig.VerifyHash(blsPublic, digest[:]) {
		return errors.New("invalid BLS proof of possession")
	}
	return verifyMLDSAProof(record[blsPublicSize:memberKeySize], record[memberKeySize+blsProofSize:], digest, proofPQContext)
}

func (d PQKeyDomain) verifyPQOnlyCandidateProof(proof, coinbase string) error {
	raw, ok := strings.CutPrefix(proof, proofPQOnlyPrefix)
	if !ok {
		return errors.New("candidate requires an ML-DSA-only ownership proof")
	}
	record, err := decodePQHex(raw, proofPQOnlySize)
	if err != nil {
		return err
	}
	if !common.IsHexAddress(coinbase) || rosterIdentity(record[:blsPublicSize]) == nil {
		return errors.New("invalid candidate identity or coinbase")
	}
	digest, err := d.proofDigest(proofPQOnlyContext, common.HexToAddress(coinbase), record[:memberKeySize])
	if err != nil {
		return err
	}
	return verifyMLDSAProof(record[blsPublicSize:memberKeySize], record[memberKeySize:], digest, proofPQOnlyContext)
}

func verifyMLDSAProof(public, signature []byte, digest common.Hash, context string) error {
	pqPublic, err := mldsa.NewPublicKey(mldsa.MLDSA44(), public)
	if err != nil {
		return fmt.Errorf("invalid ML-DSA-44 public key: %w", err)
	}
	if err := mldsa.Verify(pqPublic, digest[:], signature, &mldsa.Options{Context: context}); err != nil {
		return errors.New("invalid ML-DSA-44 proof of possession")
	}
	return nil
}

// HasPQKeyEncoding detects reserved key encodings, including malformed ones.
func HasPQKeyEncoding(key string) bool {
	return strings.HasPrefix(key, memberPQPrefix) || strings.HasPrefix(key, proofPQPrefix) ||
		strings.HasPrefix(key, proofPQOnlyPrefix) || strings.HasPrefix(key, batchPQPrefix)
}

// LegacyBLSKey returns the BLS identity represented by a member or candidate.
// Full key validation at the registration boundary precedes roster insertion.
func LegacyBLSKey(key string) string {
	if strings.HasPrefix(key, memberPQPrefix) && len(key) == len(memberPQPrefix)+2*memberKeySize {
		return key[len(memberPQPrefix) : len(memberPQPrefix)+2*blsPublicSize]
	}
	if strings.HasPrefix(key, proofPQPrefix) && len(key) == encodedProofSize {
		return key[len(proofPQPrefix) : len(proofPQPrefix)+2*blsPublicSize]
	}
	if raw, ok := strings.CutPrefix(key, proofPQOnlyPrefix); ok && len(raw) == 2*proofPQOnlySize {
		return raw[:2*blsPublicSize]
	}
	return key
}

func sameBLSKey(a, b string) bool {
	if a == b {
		return true
	}
	if !HasPQKeyEncoding(a) && !HasPQKeyEncoding(b) {
		return false
	}
	return strings.EqualFold(LegacyBLSKey(a), LegacyBLSKey(b))
}

// CandidateMemberKey removes a PoP from a proof-carrying candidate key before
// writing it to the roster. The key block retains the proof for historical sync.
func CandidateMemberKey(key string) (string, error) {
	if !HasPQKeyEncoding(key) {
		return key, nil
	}
	var record []byte
	var err error
	if raw, ok := strings.CutPrefix(key, proofPQOnlyPrefix); ok {
		record, err = decodePQHex(raw, proofPQOnlySize)
	} else {
		record, err = parsePQProof(key)
	}
	if err != nil {
		return "", err
	}
	return memberPQPrefix + hex.EncodeToString(record[:memberKeySize]), nil
}

func ValidateCandidateKey(config *params.ChainConfig, height *big.Int, domain PQKeyDomain, key, coinbase string) error {
	if !config.IsPQKeyRegistration(height) {
		if HasPQKeyEncoding(key) {
			return errors.New("PQ candidate key before registration fork")
		}
		return nil
	}
	if !HasPQKeyEncoding(key) && !config.IsPQConsensus(height) {
		return nil
	}
	if config.IsPQRetireLegacy(height) {
		return domain.verifyPQOnlyCandidateProof(key, coinbase)
	}
	record, err := parsePQProof(key)
	if err != nil {
		return err
	}
	return domain.verifyProof(record, coinbase)
}

// EncodePQRegistrations encodes a bounded batch ordered by BLS identity.
func EncodePQRegistrations(proofs []string) (string, error) {
	if len(proofs) == 0 || len(proofs) > MaxPQRegistrations {
		return "", errors.New("invalid PQ registration count")
	}
	proofs = append([]string(nil), proofs...)
	for _, proof := range proofs {
		if _, err := parsePQProof(proof); err != nil {
			return "", err
		}
	}
	sort.Strings(proofs)
	for i := 1; i < len(proofs); i++ {
		if LegacyBLSKey(proofs[i-1]) == LegacyBLSKey(proofs[i]) {
			return "", errors.New("duplicate BLS key in PQ registration")
		}
	}
	return batchPQPrefix + strings.Join(proofs, ","), nil
}

func decodePQRegistrations(batch string) ([]string, error) {
	value, ok := strings.CutPrefix(batch, batchPQPrefix)
	if !ok || len(value) < encodedProofSize || len(value) > MaxPQRegistrations*(encodedProofSize+1)-1 {
		return nil, errors.New("invalid PQ registration batch")
	}
	proofs := strings.Split(value, ",")
	canonical, err := EncodePQRegistrations(proofs)
	if err != nil {
		return nil, err
	}
	if canonical != batch {
		return nil, errors.New("noncanonical PQ registration order")
	}
	return proofs, nil
}

// ApplyPQRegistrations derives a new roster from its parent without mutating
// shared members. The caller verifies the chain-bound proofs for new blocks.
func (committee *Committee) ApplyPQRegistrations(batch string, domain *PQKeyDomain) (*Committee, error) {
	proofs, err := decodePQRegistrations(batch)
	if err != nil {
		return nil, err
	}
	next := committee.Copy()
	for _, proof := range proofs {
		member, index := next.Get(proof, PublicKey)
		if member == nil || HasPQKeyEncoding(member.Public) {
			return nil, errors.New("PQ registration requires an unregistered member of the parent committee")
		}
		memberKey, err := CandidateMemberKey(proof)
		if err != nil {
			return nil, err
		}
		if next.HasPQPublicKey(memberKey) {
			return nil, errors.New("duplicate ML-DSA-44 key in committee")
		}
		if domain != nil {
			record, err := parsePQProof(proof)
			if err != nil {
				return nil, err
			}
			if err := domain.verifyProof(record, member.CoinBase); err != nil {
				return nil, err
			}
		}
		upgraded := *member
		upgraded.Public = memberKey
		next.List[index] = &upgraded
	}
	return next, nil
}

func (committee *Committee) HasPQPublicKey(memberKey string) bool {
	if !strings.HasPrefix(memberKey, memberPQPrefix) || len(memberKey) != len(memberPQPrefix)+2*memberKeySize {
		return false
	}
	start := len(memberPQPrefix) + 2*blsPublicSize
	for _, member := range committee.List {
		if member != nil && strings.HasPrefix(member.Public, memberPQPrefix) && len(member.Public) == len(memberKey) &&
			member.Public[start:] == memberKey[start:] {
			return true
		}
	}
	return false
}

// PQRegistrationCommittee applies the proof batch and rotates the leader using
// the parent roster's identity. Registration introduces no incoming or outgoing
// member and leaves routing addresses and reward accounts intact.
func (committee *Committee) PQRegistrationCommittee(block *types.KeyBlock, domain *PQKeyDomain) (*Committee, error) {
	leader, index := committee.Get(block.LeaderPubKey(), PublicKey)
	if leader == nil || leader.Public != block.LeaderPubKey() || leader.CoinBase != block.LeaderAddress() {
		return nil, errors.New("invalid leader in PQ registration")
	}
	if block.InAddress() != "" || block.OutPubKey() != "" || block.OutAddress(0) != "" {
		return nil, errors.New("PQ registration cannot replace committee members")
	}
	next, err := committee.ApplyPQRegistrations(block.InPubKey(), domain)
	if err != nil {
		return nil, err
	}
	next.Add(nil, index, "")
	return next, nil
}
