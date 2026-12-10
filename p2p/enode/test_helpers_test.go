package enode

import "crypto/ecdsa"

// The existing node database fixtures use uncompressed hex public keys.
func hexPubkey(encoded string) *ecdsa.PublicKey {
	key, err := parsePubkey(encoded)
	if err != nil {
		panic(err)
	}
	return key
}
