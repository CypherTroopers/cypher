package hotstuff

import (
	"bytes"
	"crypto/mldsa"
	"encoding/binary"
	"errors"
	"math/bits"

	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto/bls"
)

const (
	PQVoteViewContext = "CPH-HS-VIEW-v1"
	dualQCVersion     = 0x02
	blsSignatureSize  = 32 // compressed BN254 G1
	qcHeaderSize      = 3  // version and uint16 BLS signature length
	dualQCPrefixSize  = qcHeaderSize + blsSignatureSize
	pqQCPrefixSize    = 3 // parameter ID and uint16 signature count
	maxDualQCSigners  = (types.MaxSignInfoSignatureSize - dualQCPrefixSize - pqQCPrefixSize) / mldsa.MLDSA44SignatureSize
	maxPQQCSize       = pqQCPrefixSize + maxDualQCSigners*mldsa.MLDSA44SignatureSize
)

var ErrInvalidPQQC = errors.New("hotstuff invalid post-quantum quorum certificate")
var ErrInvalidPQVote = errors.New("hotstuff invalid or missing ML-DSA vote")

// EncodeDualQC encodes the BLS and PQ signatures for SignInfo.Signature. The
// mask is stored separately in SignInfo.Exceptions and applies to both parts.
func EncodeDualQC(blsSig, pqQC []byte) ([]byte, error) {
	if len(blsSig) != blsSignatureSize || pqQCCount(pqQC) == 0 {
		return nil, ErrInvalidPQQC
	}
	signature := make([]byte, 0, dualQCPrefixSize+len(pqQC))
	signature = binary.BigEndian.AppendUint16(append(signature, dualQCVersion), blsSignatureSize)
	signature = append(signature, blsSig...)
	return append(signature, pqQC...), nil
}

// DecodeDualQC accepts the v2 envelope carrying both signatures. Before the fork there is no
// version byte, and a raw BLS signature can begin with any byte.
func DecodeDualQC(signature []byte) (blsSig, pqQC []byte, err error) {
	if len(signature) < dualQCPrefixSize+pqQCPrefixSize || len(signature) > types.MaxSignInfoSignatureSize ||
		signature[0] != dualQCVersion || binary.BigEndian.Uint16(signature[1:3]) != blsSignatureSize ||
		pqQCCount(signature[dualQCPrefixSize:]) == 0 {
		return nil, nil, ErrInvalidPQQC
	}
	return signature[3:dualQCPrefixSize], signature[dualQCPrefixSize:], nil
}

// EncodePQOnlyQC writes the v2 envelope with a zero BLS length.
func EncodePQOnlyQC(pqQC []byte) ([]byte, error) {
	if pqQCCount(pqQC) == 0 {
		return nil, ErrInvalidPQQC
	}
	return append([]byte{dualQCVersion, 0, 0}, pqQC...), nil
}

func DecodePQOnlyQC(signature []byte) ([]byte, error) {
	if len(signature) < qcHeaderSize+pqQCPrefixSize || len(signature) > types.MaxSignInfoSignatureSize ||
		signature[0] != dualQCVersion || signature[1] != 0 || signature[2] != 0 ||
		pqQCCount(signature[qcHeaderSize:]) == 0 {
		return nil, ErrInvalidPQQC
	}
	return signature[qcHeaderSize:], nil
}

func pqQCCount(pqQC []byte) int {
	if len(pqQC) < pqQCPrefixSize || len(pqQC) > maxPQQCSize || pqQC[0] != pqVoteMLDSA44 {
		return 0
	}
	count := int(binary.BigEndian.Uint16(pqQC[1:3]))
	if len(pqQC) != pqQCPrefixSize+count*mldsa.MLDSA44SignatureSize {
		return 0
	}
	return count
}

func (qc *QC) encodePQQC(newView bool) []byte {
	if len(qc.pqVotes) == 0 || len(qc.pqVotes) > maxDualQCSigners {
		return nil
	}
	pqQC := make([]byte, 0, pqQCPrefixSize+len(qc.pqVotes)*mldsa.MLDSA44SignatureSize)
	pqQC = binary.BigEndian.AppendUint16(append(pqQC, pqVoteMLDSA44), uint16(len(qc.pqVotes)))
	for _, entry := range qc.pqVotes {
		sig := entry.vote.TSig
		if newView {
			sig = entry.vote.KSig
		}
		if len(sig) != mldsa.MLDSA44SignatureSize {
			return nil
		}
		pqQC = append(pqQC, sig...)
	}
	return pqQC
}

// VerifyDualQC checks both signatures against the same canonical signer mask
// and the committee that authorized the state at number.
func VerifyDualQC(blsSig, pqQC, mask, state []byte, group []*bls.PublicKey, committee *PQVoteCommittee, number uint64, context string) bool {
	if !validPQCertificate(pqQC, mask, len(group)) || committee == nil || len(blsSig) != blsSignatureSize {
		return false
	}
	var signature bls.Sign
	if signature.Deserialize(blsSig) != nil || !bytes.Equal(signature.Serialize(), blsSig) ||
		!VerifySignature(blsSig, mask, state, group, CalcThreshold(len(group))) {
		return false
	}
	return verifyPQCertificate(pqQC, mask, state, group, committee, number, context)
}

// VerifyPQOnlyQC authenticates every selected signer using its registered ML-DSA key.
func VerifyPQOnlyQC(pqQC, mask, state []byte, group []*bls.PublicKey, committee *PQVoteCommittee, number uint64, context string) bool {
	return committee != nil && validPQCertificate(pqQC, mask, len(group)) &&
		verifyPQCertificate(pqQC, mask, state, group, committee, number, context)
}

func validPQCertificate(pqQC, mask []byte, committeeSize int) bool {
	count := pqQCCount(pqQC)
	return committeeSize >= 2 && count >= CalcThreshold(committeeSize) &&
		len(mask) == (committeeSize+7)/8 && validQCSignerCount(mask, committeeSize, count)
}

func verifyPQCertificate(pqQC, mask, state []byte, group []*bls.PublicKey, committee *PQVoteCommittee, number uint64, context string) bool {
	digest := committee.Domain.Digest(number, state)
	options := &mldsa.Options{Context: context}
	usedKeys := make(map[string]struct{}, pqQCCount(pqQC))
	offset := pqQCPrefixSize
	for index, member := range group {
		if mask[index/8]&(1<<uint(index%8)) == 0 {
			continue
		}
		if member == nil {
			return false
		}
		key := committee.PublicKeys[string(member.Serialize())]
		if _, exists := usedKeys[string(key)]; exists {
			return false
		}
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA44(), key)
		if err != nil || mldsa.Verify(pub, digest[:], pqQC[offset:offset+mldsa.MLDSA44SignatureSize], options) != nil {
			return false
		}
		usedKeys[string(key)] = struct{}{}
		offset += mldsa.MLDSA44SignatureSize
	}
	return true
}

func validQCSignerCount(mask []byte, committeeSize, count int) bool {
	if extra := committeeSize % 8; extra != 0 && mask[len(mask)-1]>>uint(extra) != 0 {
		return false
	}
	set := 0
	for _, value := range mask {
		set += bits.OnesCount8(value)
	}
	return set == count
}
