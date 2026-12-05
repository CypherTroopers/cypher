package types

import (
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
