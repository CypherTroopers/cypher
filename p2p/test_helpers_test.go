package p2p

import (
	"crypto/ecdsa"
	"crypto/rand"
	"net"

	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/p2p/enode"
	"golang.org/x/crypto/sha3"
)

// Shared fixtures referenced by the existing peer and RLPx test suites.
func newkey() *ecdsa.PrivateKey {
	key, err := crypto.GenerateKey()
	if err != nil {
		panic(err)
	}
	return key
}

func randomID() enode.ID {
	var id enode.ID
	if _, err := rand.Read(id[:]); err != nil {
		panic(err)
	}
	return id
}

// Peer unit tests start after authentication and use matching fixed frame keys.
// Handshake tests continue to use the real key agreement and identity checks.
func newTestTransport(_ *ecdsa.PublicKey, fd net.Conn) transport {
	t := newRLPX(fd, false).(*rlpx)
	t.rw = newRLPXFrameRW(fd, secrets{
		AES: crypto.Keccak256(), MAC: crypto.Keccak256(),
		IngressMAC: sha3.NewLegacyKeccak256(), EgressMAC: sha3.NewLegacyKeccak256(),
	})
	return &peerTestTransport{t}
}

type peerTestTransport struct{ *rlpx }

// The peer fixture has no remote read loop to consume a final disconnect
// frame. Closing its pipe immediately keeps teardown independent of RLPx's
// production disconnect-write timeout.
func (t *peerTestTransport) close(error) { t.fd.Close() }
