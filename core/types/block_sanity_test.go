package types

import (
	"bytes"
	"strings"
	"testing"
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
