package types

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/cypherium/cypher/rlp"
)

func TestHeaderSanityCheckSignInfoBounds(t *testing.T) {
	cases := []struct {
		name       string
		signature  int
		exceptions int
		wantError  string
	}{
		{name: "legacy", signature: 32, exceptions: 3},
		{name: "limits", signature: 128 * 1024, exceptions: 1024},
		{name: "oversized signature", signature: 128*1024 + 1, wantError: "signinfo signature"},
		{name: "oversized signer mask", exceptions: 1025, wantError: "signinfo exceptions"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			header := &Header{SignInfo: SignInfo{
				Signature:  make([]byte, tc.signature),
				Exceptions: make([]byte, tc.exceptions),
			}}
			err := header.SanityCheck()
			if tc.wantError == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("SanityCheck error = %v, want %q", err, tc.wantError)
			}
		})
	}
}

func TestSTARKQCSignInfoLimit(t *testing.T) {
	proof := bytes.Repeat([]byte{0x42}, MaxSTARKQCSize-starkQCHeader)
	qc, err := EncodeSTARKQC(proof)
	if err != nil || len(qc) != MaxSTARKQCSize {
		t.Fatalf("encoded size %d: %v", len(qc), err)
	}
	decoded, err := DecodeSTARKQC(qc)
	if err != nil || !bytes.Equal(decoded, proof) {
		t.Fatalf("proof round trip: %v", err)
	}
	header := &Header{SignInfo: SignInfo{Signature: qc}}
	if err := header.SanityCheck(); err == nil {
		t.Fatal("allowed a STARK QC before activation")
	}
	if err := header.SanityCheckWithSTARKQC(true); err != nil {
		t.Fatalf("rejected a STARK QC at the 512 KiB limit: %v", err)
	}
	for _, invalid := range [][]byte{
		append(qc, 0), qc[:len(qc)-1], make([]byte, MaxSignInfoSignatureSize+1),
	} {
		header.SignInfo.Signature = invalid
		if err := header.SanityCheckWithSTARKQC(true); err == nil {
			t.Fatalf("allowed invalid certificate of %d bytes", len(invalid))
		}
	}
	if _, err := EncodeSTARKQC(append(proof, 0)); err == nil {
		t.Fatal("encoded an oversized proof")
	}
}

func TestHybridSTARKQCFramingAndLimit(t *testing.T) {
	proof := bytes.Repeat([]byte{0x42}, MaxSTARKQCSize-starkQCHeader)
	pqQC, err := EncodeSTARKQC(proof)
	if err != nil {
		t.Fatal(err)
	}
	blsSig := bytes.Repeat([]byte{0x24}, hybridSTARKQCBLSSignatureSize)
	qc, err := EncodeHybridSTARKQC(blsSig, pqQC)
	if err != nil || len(qc) != MaxHybridSTARKQCSize {
		t.Fatalf("hybrid QC size %d: %v", len(qc), err)
	}
	bls, pq, err := DecodeHybridSTARKQC(qc)
	if err != nil || !bytes.Equal(bls, blsSig) || !bytes.Equal(pq, pqQC) {
		t.Fatalf("hybrid QC round trip: %v", err)
	}
	if IsSTARKQC(qc) || IsHybridSTARKQC(pqQC) {
		t.Fatal("hybrid and PQ-only QC formats are not distinct")
	}
	if _, err := DecodeSTARKQC(qc); err == nil {
		t.Fatal("hybrid QC decoded as PQ-only")
	}
	if _, _, err := DecodeHybridSTARKQC(pqQC); err == nil {
		t.Fatal("PQ-only QC decoded as hybrid")
	}
	header := &Header{SignInfo: SignInfo{Signature: qc}}
	if err := header.SanityCheck(); err == nil {
		t.Fatal("hybrid STARK QC accepted before P2")
	}
	if err := header.SanityCheckWithSTARKQC(true); err != nil {
		t.Fatalf("maximum-sized hybrid STARK QC rejected: %v", err)
	}
	for _, invalid := range [][]byte{
		append(bytes.Clone(qc), 0),
		qc[:len(qc)-1],
		qc[:hybridSTARKQCPrefixSize],
		qc[:len(hybridSTARKQCFormat)],
	} {
		header.SignInfo.Signature = invalid
		if _, _, err := DecodeHybridSTARKQC(invalid); err == nil {
			t.Fatalf("decoded malformed hybrid QC of %d bytes", len(invalid))
		}
		if err := header.SanityCheckWithSTARKQC(true); err == nil {
			t.Fatalf("sanity check accepted malformed hybrid QC of %d bytes", len(invalid))
		}
	}
	for _, invalidBLS := range [][]byte{nil, blsSig[:len(blsSig)-1], append(bytes.Clone(blsSig), 0)} {
		if _, err := EncodeHybridSTARKQC(invalidBLS, pqQC); err == nil {
			t.Fatal("encoded a hybrid QC without an exact BLS signature")
		}
	}
	if _, err := EncodeHybridSTARKQC(blsSig, append(bytes.Clone(pqQC), 0)); err == nil {
		t.Fatal("encoded a hybrid QC with trailing proof bytes")
	}
}

func TestFinalityQCEnvelopeAndCommitState(t *testing.T) {
	legacyPrefix := make([]byte, 32)
	copy(legacyPrefix, finalityQCFormat)
	if IsFinalityQC(legacyPrefix) {
		t.Fatal("a historical BLS signature prefix was treated as finality framing")
	}
	proofQC, err := EncodeSTARKQC(bytes.Repeat([]byte{0x42}, MaxSTARKQCSize-starkQCHeader))
	if err != nil {
		t.Fatal(err)
	}
	hybridQC, err := EncodeHybridSTARKQC(bytes.Repeat([]byte{0x24}, hybridSTARKQCBLSSignatureSize), proofQC)
	if err != nil {
		t.Fatal(err)
	}
	for _, inner := range [][]byte{bytes.Repeat([]byte{0x24}, MaxSignInfoSignatureSize), proofQC, hybridQC} {
		encoded, err := EncodeFinalityQC(19, inner)
		if err != nil {
			t.Fatal(err)
		}
		round, decoded, err := DecodeFinalityQC(encoded)
		if err != nil || round != 19 || !bytes.Equal(decoded, inner) {
			t.Fatalf("finality QC round trip: round %d, error %v", round, err)
		}
		header := &Header{SignInfo: SignInfo{Signature: encoded}}
		if err := header.SanityCheckWithSTARKQC(true); err != nil {
			t.Fatalf("framed inner QC of %d bytes rejected: %v", len(inner), err)
		}
		if IsSTARKQC(inner) || IsHybridSTARKQC(inner) {
			if err := header.SanityCheck(); err == nil {
				t.Fatal("finality wrapper bypassed the STARK activation gate")
			}
		}
		if len(inner) == MaxHybridSTARKQCSize && len(encoded) != MaxFinalityQCSize {
			t.Fatal("finality size limit does not cover the maximum hybrid QC")
		}
		for _, malformed := range [][]byte{encoded[:len(encoded)-1], append(bytes.Clone(encoded), 0), encoded[:finalityQCHeaderSize]} {
			if _, _, err := DecodeFinalityQC(malformed); err == nil {
				t.Fatal("decoded malformed finality wrapper")
			}
			header.SignInfo.Signature = malformed
			if err := header.SanityCheckWithSTARKQC(true); err == nil {
				t.Fatal("sanity check accepted malformed finality wrapper")
			}
		}
		if _, err := EncodeFinalityQC(20, encoded); err == nil {
			t.Fatal("encoded a nested finality wrapper")
		}
	}
	inner := []byte{1}
	if _, err := EncodeFinalityQC(0, inner); err == nil {
		t.Fatal("encoded a round-zero finality certificate")
	}
	encoded, err := EncodeFinalityQC(1, inner)
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint32(encoded[len(finalityQCFormat)+8:], 2)
	if _, _, err := DecodeFinalityQC(encoded); err == nil {
		t.Fatal("ignored finality payload length mismatch")
	}
	binary.BigEndian.PutUint32(encoded[len(finalityQCFormat)+8:], 1)
	binary.BigEndian.PutUint64(encoded[len(finalityQCFormat):], 0)
	if _, _, err := DecodeFinalityQC(encoded); err == nil {
		t.Fatal("decoded a round-zero finality certificate")
	}
	proposal := []byte("same block")
	if bytes.Equal(FinalityVoteState(1, proposal), proposal) ||
		bytes.Equal(FinalityVoteState(1, proposal), FinalityVoteState(2, proposal)) ||
		bytes.Equal(FinalityVoteState(1, proposal), FinalityVoteState(1, []byte("another block"))) {
		t.Fatal("commit vote state did not distinguish round and proposal")
	}
}

func TestFinalityBlockAndHeaderSerialization(t *testing.T) {
	proof, err := EncodeSTARKQC(bytes.Repeat([]byte{0x42}, MaxSTARKQCSize-starkQCHeader))
	if err != nil {
		t.Fatal(err)
	}
	hybrid, err := EncodeHybridSTARKQC(bytes.Repeat([]byte{0x24}, hybridSTARKQCBLSSignatureSize), proof)
	if err != nil {
		t.Fatal(err)
	}
	for name, inner := range map[string][]byte{"native": {2, 3, 4}, "P2 maximum": hybrid, "P3 maximum": proof} {
		t.Run(name, func(t *testing.T) {
			certificate, err := EncodeFinalityQC(7, inner)
			if err != nil {
				t.Fatal(err)
			}
			header := &Header{Number: big.NewInt(20), Difficulty: big.NewInt(1), Extra: []byte{},
				KeyInfo: []byte{1, 2, 3}, SignInfo: SignInfo{Signature: certificate, Exceptions: []byte{7}}}
			block := NewBlockWithHeader(header)
			binaryBlock, err := rlp.EncodeToBytes(block)
			if err != nil {
				t.Fatal(err)
			}
			var restored Block
			if err := rlp.DecodeBytes(binaryBlock, &restored); err != nil {
				t.Fatal(err)
			}
			if restored.Hash() != block.Hash() || !bytes.Equal(restored.SignInfo().Signature, certificate) ||
				!bytes.Equal(restored.SignInfo().Exceptions, header.SignInfo.Exceptions) || !bytes.Equal(restored.Header().KeyInfo, header.KeyInfo) {
				t.Fatal("RLP block import/export changed the certificate or key information")
			}
			encoded, err := json.Marshal(header)
			if err != nil {
				t.Fatal(err)
			}
			var decoded Header
			if err := json.Unmarshal(encoded, &decoded); err != nil {
				t.Fatal(err)
			}
			if decoded.Hash() != header.Hash() || !bytes.Equal(decoded.SignInfo.Signature, certificate) ||
				!bytes.Equal(decoded.SignInfo.Exceptions, header.SignInfo.Exceptions) || !bytes.Equal(decoded.KeyInfo, header.KeyInfo) {
				t.Fatal("JSON header import/export changed the certificate or key information")
			}
			var oldFields map[string]json.RawMessage
			if err := json.Unmarshal(encoded, &oldFields); err != nil {
				t.Fatal(err)
			}
			delete(oldFields, "signInfo")
			delete(oldFields, "keyInfo")
			oldJSON, err := json.Marshal(oldFields)
			if err != nil {
				t.Fatal(err)
			}
			var oldHeader Header
			if err := json.Unmarshal(oldJSON, &oldHeader); err != nil {
				t.Fatalf("historical JSON without optional finality fields was rejected: %v", err)
			}
			copied := block.Header()
			copied.SignInfo.Signature[0] ^= 1
			copied.SignInfo.Exceptions[0] ^= 1
			copied.KeyInfo[0] ^= 1
			if !bytes.Equal(block.SignInfo().Signature, certificate) || block.SignInfo().Exceptions[0] != 7 || block.Header().KeyInfo[0] != 1 {
				t.Fatal("a copied header shares mutable certificate or committee bytes")
			}
		})
	}
}
