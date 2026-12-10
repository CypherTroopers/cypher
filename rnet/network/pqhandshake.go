package network

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync/atomic"
	"time"

	"github.com/cypherium/cypher/crypto"
)

const (
	pqVersion          = 1
	pqAuthVersion      = 2
	pqHandshakeTimeout = 5 * time.Second
	pqProbeTimeout     = 2 * time.Second
	pqMaxPending       = 64

	pqPublicSize     = 64 // BN254
	pqSigSize        = 32
	pqNonceSize      = 32
	pqX25519Size     = 32
	pqTagSize        = 16       // AES-GCM
	pqProbeMaxRecord = 4 * 1024 // ServerIdentity and reachability messages

	pqClientEK   = 2 // version and reserved flags
	pqClientX255 = pqClientEK + mlkem.EncapsulationKeySize768
	pqClientRand = pqClientX255 + pqX25519Size
	pqClientHas  = pqClientRand + pqNonceSize
	pqClientBLS  = pqClientHas + 1
	pqClientSize = pqClientBLS + pqPublicSize

	pqServerCT   = 1 // version
	pqServerX255 = pqServerCT + mlkem.CiphertextSize768
	pqServerRand = pqServerX255 + pqX25519Size
	pqServerBLS  = pqServerRand + pqNonceSize
	pqServerSize = pqServerBLS + pqPublicSize // before the signature
)

var (
	pqMagic         = []byte{0xCC, 0xFF, 0xD1}
	errPQNoReply    = errors.New("rnet PQ peer sent no handshake response")
	errPQRequired   = errors.New("rnet requires PQ encryption")
	errPQHandshake  = errors.New("invalid rnet PQ handshake")
	errPQIdentity   = errors.New("rnet PQ peer identity mismatch")
	errPQRecord     = errors.New("invalid rnet PQ encrypted record")
	defaultPQPolicy atomic.Uint32 // zero: prefer PQ, one: legacy, two: require PQ, three: require v2
)

// PQMember is a BLS public key and its current address in the committee roster.
type PQMember struct {
	Address   string
	PublicKey []byte
}

// PQIdentity supplies the immutable local signer and committee roster used to
// authenticate peers. An empty local key allows encryption without membership.
type PQIdentity interface {
	LocalBLS() (publicKey []byte, sign func(digest []byte) []byte)
	CommitteeBLS() []PQMember
	VerifyBLSDigest(publicKey, digest, signature []byte) bool
}

// PQAuthMember adds the ML-DSA key registered for the BLS member identity.
type PQAuthMember struct {
	PQMember
	MLDSAKey []byte
}

// PQAuthIdentity reports the current committed roster and local credentials.
// Returned slices are immutable snapshots. A nil roster disables v2.
type PQAuthIdentity interface {
	LocalMLDSA() (blsIdentity, public []byte, key *mldsa.PrivateKey)
	CommitteeMLDSA() []PQAuthMember
	RnetAuthDomain() [32]byte
}

// SetPQMode sets the encryption policy for subsequently created KCP listeners
// and standalone connections. Requiring PQ also enables it.
func SetPQMode(enabled, required, authenticate bool) {
	switch {
	case authenticate:
		defaultPQPolicy.Store(3)
	case required:
		defaultPQPolicy.Store(2)
	case enabled:
		defaultPQPolicy.Store(0)
	default:
		defaultPQPolicy.Store(1)
	}
}

type pqOptions struct {
	enabled, required bool
	authenticate      bool
	identity          PQIdentity
	requirePQAuth     func() bool
}

func (opts pqOptions) effective() pqOptions {
	if opts.requirePQAuth != nil && opts.requirePQAuth() {
		opts.enabled = true
		opts.required = true
		opts.authenticate = true
	}
	return opts
}

func defaultPQOptions() pqOptions {
	mode := defaultPQPolicy.Load()
	return pqOptions{enabled: mode != 1, required: mode >= 2, authenticate: mode == 3}
}

type pqCipher struct {
	aead    cipher.AEAD
	counter uint64
}

type pqSession struct {
	send, receive pqCipher
	peerKey       []byte // verified proof of possession, if presented
	auth          *pqSessionAuth
}

type pqSessionAuth struct {
	localID []byte
	localPQ []byte
	peerKey []byte // verified ML-DSA roster key, indexed by pqSession.peerKey
}

func (s *pqSessionAuth) mutual() bool {
	return len(s.localPQ) != 0 && len(s.peerKey) != 0
}

func pqHeader(magic []byte, length uint32) [def_headerSize]byte {
	var header [def_headerSize]byte
	putInt24(length, header[:])
	copy(header[3:], magic)
	return header
}

func writeKCPBytes(w io.Writer, b []byte) (int, error) {
	sent := 0
	for sent < len(b) {
		n, err := w.Write(b[sent:])
		sent += n
		if err != nil {
			return sent, err
		}
		if n == 0 {
			return sent, io.ErrShortWrite
		}
	}
	return sent, nil
}

func writePQPacket(w io.Writer, header [def_headerSize]byte, body []byte) error {
	if _, err := writeKCPBytes(w, header[:]); err != nil {
		return err
	}
	_, err := writeKCPBytes(w, body)
	return err
}

func readPQPacket(r io.Reader, header [def_headerSize]byte, minSize, maxSize int) ([]byte, error) {
	size := int(readInt24(header[:]))
	if !bytes.Equal(header[3:], pqMagic) || size < minSize || size > maxSize {
		return nil, errPQHandshake
	}
	body := make([]byte, size)
	_, err := io.ReadFull(r, body)
	return body, err
}

func (c *pqCipher) seal(header [def_headerSize]byte, plaintext []byte) ([]byte, error) {
	if c.counter == math.MaxUint64 {
		return nil, errPQRecord
	}
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], c.counter)
	c.counter++
	return c.aead.Seal(nil, nonce[:], plaintext, header[:]), nil
}

func (c *pqCipher) open(header [def_headerSize]byte, ciphertext []byte) ([]byte, error) {
	if c.counter == math.MaxUint64 {
		return nil, errPQRecord
	}
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], c.counter)
	plaintext, err := c.aead.Open(ciphertext[:0], nonce[:], ciphertext, header[:])
	if err != nil {
		return nil, errPQRecord
	}
	c.counter++
	return plaintext, nil
}

func (c *pqCipher) sendFinish(w io.Writer, finish []byte) error {
	header := pqHeader(pqMagic, uint32(len(finish)+pqTagSize))
	body, err := c.seal(header, finish)
	if err != nil {
		return err
	}
	return writePQPacket(w, header, body)
}

func (c *pqCipher) receiveFinish(r io.Reader, minSize, maxSize int) ([]byte, error) {
	var header [def_headerSize]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	body, err := readPQPacket(r, header, minSize+pqTagSize, maxSize+pqTagSize)
	if err != nil {
		return nil, err
	}
	return c.open(header, body)
}

func newPQSession(kem, x25519, clientNonce, serverNonce, transcript []byte, label string, client bool) (*pqSession, error) {
	secret := append(append([]byte(nil), kem...), x25519...)
	defer clear(secret)
	salt := append(append([]byte(nil), clientNonce...), serverNonce...)
	prk, err := hkdf.Extract(sha256.New, secret, salt)
	if err != nil {
		return nil, err
	}
	defer clear(prk)
	derive := func(direction string) (pqCipher, error) {
		key, err := hkdf.Expand(sha256.New, prk, label+" "+direction+" "+fmt.Sprintf("%x", transcript), 32)
		if err != nil {
			return pqCipher{}, err
		}
		defer clear(key)
		block, err := aes.NewCipher(key)
		if err != nil {
			return pqCipher{}, err
		}
		aead, err := cipher.NewGCM(block)
		return pqCipher{aead: aead}, err
	}
	c2s, err := derive("c2s")
	if err != nil {
		return nil, err
	}
	s2c, err := derive("s2c")
	if err != nil {
		return nil, err
	}
	if client {
		return &pqSession{send: c2s, receive: s2c}, nil
	}
	return &pqSession{send: s2c, receive: c2s}, nil
}

func pqTranscript(parts ...[]byte) []byte {
	hash := sha256.New()
	for _, part := range parts {
		hash.Write(part)
	}
	return hash.Sum(nil)
}

type pqHandshakeAuth struct {
	version   byte
	label     string
	identity  PQIdentity
	bind      [32]byte
	members   []PQAuthMember
	public    []byte // BLS identity in both versions
	localPQ   []byte
	key       *mldsa.PrivateKey
	sign      func([]byte) []byte
	maxSigLen int
}

func (opts pqOptions) handshakeAuth() (pqHandshakeAuth, error) {
	if !opts.authenticate {
		a := pqHandshakeAuth{version: pqVersion, label: "CPH-RNET-v1", identity: opts.identity, maxSigLen: pqSigSize}
		if opts.identity != nil {
			a.public, a.sign = opts.identity.LocalBLS()
		}
		return a, nil
	}
	a := pqHandshakeAuth{version: pqAuthVersion, label: "CPH-RNET-v2", maxSigLen: mldsa.MLDSA44SignatureSize}
	provider, ok := opts.identity.(PQAuthIdentity)
	if !ok {
		return a, errPQIdentity
	}
	a.bind, a.members = provider.RnetAuthDomain(), provider.CommitteeMLDSA()
	if len(a.members) == 0 {
		return a, errPQIdentity
	}
	id, public, key := provider.LocalMLDSA()
	if member := pqAuthMember(a.members, id); member != nil {
		if key == nil || len(public) != mldsa.MLDSA44PublicKeySize || !bytes.Equal(public, member.MLDSAKey) {
			return a, errPQIdentity
		}
		a.public, a.localPQ, a.key = id, public, key
	}
	return a, nil
}

func (a *pqHandshakeAuth) transcript(hello, response []byte) []byte {
	if a.version == pqAuthVersion {
		return pqTranscript([]byte(a.label), a.bind[:], hello, response)
	}
	return pqTranscript(hello, response)
}

func (a *pqHandshakeAuth) signature(role string, transcript []byte) ([]byte, error) {
	if len(a.public) == 0 && a.sign == nil {
		return []byte{0, 0}, nil
	}
	if len(a.public) != pqPublicSize {
		return nil, errPQIdentity
	}
	digest := crypto.Keccak256([]byte(a.label+"-"+role), transcript)
	var signature []byte
	if a.key != nil {
		var err error
		signature, err = a.key.Sign(rand.Reader, digest, &mldsa.Options{Context: a.label})
		if err != nil {
			return nil, errPQIdentity
		}
	} else if a.sign != nil {
		signature = a.sign(digest)
	}
	if len(signature) != a.maxSigLen {
		return nil, errPQIdentity
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(signature))), signature...), nil
}

func (a *pqHandshakeAuth) verify(public []byte, role string, transcript, encoded []byte) ([]byte, error) {
	if len(encoded) < 2 || int(binary.BigEndian.Uint16(encoded)) != len(encoded)-2 {
		return nil, errPQHandshake
	}
	if len(public) == 0 && len(encoded) == 2 {
		return nil, nil
	}
	if len(public) != pqPublicSize || len(encoded) != 2+a.maxSigLen {
		return nil, errPQIdentity
	}
	digest := crypto.Keccak256([]byte(a.label+"-"+role), transcript)
	if a.version == pqAuthVersion {
		member := pqAuthMember(a.members, public)
		if member == nil {
			return nil, errPQIdentity
		}
		key, err := mldsa.NewPublicKey(mldsa.MLDSA44(), member.MLDSAKey)
		if err != nil || mldsa.Verify(key, digest, encoded[2:], &mldsa.Options{Context: a.label}) != nil {
			return nil, errPQIdentity
		}
		return member.MLDSAKey, nil
	}
	if a.identity == nil || !a.identity.VerifyBLSDigest(public, digest, encoded[2:]) {
		return nil, errPQIdentity
	}
	return nil, nil
}

func (s *pqSession) checkPeerAddress(identity PQIdentity, address string) error {
	if s.auth != nil {
		provider, ok := identity.(PQAuthIdentity)
		if !ok || !pqAuthAddress(provider.CommitteeMLDSA(), address, s.peerKey, s.auth.peerKey) {
			return errPQIdentity
		}
		return nil
	}
	if identity == nil {
		return nil
	}
	for _, member := range identity.CommitteeBLS() {
		if member.Address == "" {
			continue
		}
		sameKey := bytes.Equal(member.PublicKey, s.peerKey)
		if (member.Address == address) != sameKey {
			return errPQIdentity
		}
	}
	return nil
}

func pqAuthMember(members []PQAuthMember, public []byte) *PQAuthMember {
	if len(public) != 0 {
		for i := range members {
			if bytes.Equal(members[i].PublicKey, public) {
				return &members[i]
			}
		}
	}
	return nil
}

func pqAuthAddress(members []PQAuthMember, address string, blsID, key []byte) bool {
	if len(members) == 0 {
		return false
	}
	for _, member := range members {
		if address != "" && address == member.Address && !bytes.Equal(blsID, member.PublicKey) {
			return false
		}
	}
	if len(blsID) == 0 {
		return len(key) == 0
	}
	member := pqAuthMember(members, blsID)
	// An address can be missing while the node reconstructs its routing table.
	return member != nil && len(key) == mldsa.MLDSA44PublicKeySize && bytes.Equal(key, member.MLDSAKey) &&
		(member.Address == "" || member.Address == address)
}

func (a *pqHandshakeAuth) bindSession(s *pqSession, peerIdentity, peerKey []byte) {
	s.peerKey = bytes.Clone(peerIdentity)
	if a.version == pqAuthVersion {
		s.auth = &pqSessionAuth{localID: a.public, localPQ: a.localPQ, peerKey: bytes.Clone(peerKey)}
	}
}

// clientPQHandshake permits a compatibility retry only if no response byte
// arrives during the probe. Any received handshake data must verify.
func clientPQHandshake(conn net.Conn, opts pqOptions, target string) (*pqSession, error) {
	auth, err := opts.handshakeAuth()
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(pqHandshakeTimeout)
	conn.SetDeadline(deadline)
	defer conn.SetDeadline(time.Time{})

	kem, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	classical, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	var hello [pqClientSize]byte
	hello[0] = auth.version
	copy(hello[pqClientEK:pqClientX255], kem.EncapsulationKey().Bytes())
	copy(hello[pqClientX255:pqClientRand], classical.PublicKey().Bytes())
	if _, err := rand.Read(hello[pqClientRand:pqClientHas]); err != nil {
		return nil, err
	}
	if len(auth.public) != 0 {
		if len(auth.public) != pqPublicSize {
			return nil, errPQIdentity
		}
		hello[pqClientHas] = 1
		copy(hello[pqClientBLS:], auth.public)
	}
	if err := writePQPacket(conn, pqHeader(pqMagic, pqClientSize), hello[:]); err != nil {
		return nil, err
	}
	if !opts.required && !opts.authenticate {
		conn.SetReadDeadline(time.Now().Add(pqProbeTimeout))
	}
	var header [def_headerSize]byte
	if n, err := io.ReadFull(conn, header[:]); err != nil {
		if !opts.required && !opts.authenticate && n == 0 && isKCPTimeout(err) {
			return nil, errPQNoReply
		}
		return nil, err
	}
	conn.SetReadDeadline(deadline)
	response, err := readPQPacket(conn, header, pqServerSize+2, pqServerSize+2+auth.maxSigLen)
	if err != nil {
		return nil, err
	}
	if response[0] != auth.version {
		return nil, errPQHandshake
	}

	peerKey := response[pqServerBLS:pqServerSize]
	if bytes.Equal(peerKey, make([]byte, pqPublicSize)) {
		peerKey = nil
	}
	th1 := auth.transcript(hello[:], response[:pqServerSize])
	peerMLDSA, err := auth.verify(peerKey, "server", th1, response[pqServerSize:])
	if err != nil {
		return nil, err
	}
	th2 := pqTranscript(th1, response[pqServerSize+2:])
	kemSecret, err := kem.Decapsulate(response[pqServerCT:pqServerX255])
	if err != nil {
		return nil, err
	}
	defer clear(kemSecret)
	x25519, err := pqECDH(classical, response[pqServerX255:pqServerRand])
	if err != nil {
		return nil, err
	}
	defer clear(x25519)
	session, err := newPQSession(kemSecret, x25519, hello[pqClientRand:pqClientHas], response[pqServerRand:pqServerBLS], th2, auth.label, true)
	if err != nil {
		return nil, err
	}
	auth.bindSession(session, peerKey, peerMLDSA)
	if err := session.checkPeerAddress(opts.identity, target); err != nil {
		return nil, err
	}
	finish, err := auth.signature("client", th2)
	if err != nil {
		return nil, err
	}
	if err := session.send.sendFinish(conn, finish); err != nil {
		return nil, err
	}
	if _, err := session.receive.receiveFinish(conn, 0, 0); err != nil {
		return nil, err
	}
	return session, nil
}

func serverPQHandshake(conn net.Conn, header [def_headerSize]byte, opts pqOptions) (*pqSession, error) {
	hello, err := readPQPacket(conn, header, pqClientSize, pqClientSize)
	if err != nil {
		return nil, err
	}
	auth, err := opts.handshakeAuth()
	if err != nil {
		return nil, err
	}
	if hello[0] != auth.version || hello[1] != 0 {
		return nil, errPQHandshake
	}
	var peerKey []byte
	switch hello[pqClientHas] {
	case 0:
		if !bytes.Equal(hello[pqClientBLS:], make([]byte, pqPublicSize)) {
			return nil, errPQHandshake
		}
	case 1:
		peerKey = hello[pqClientBLS:]
	default:
		return nil, errPQHandshake
	}
	kem, err := mlkem.NewEncapsulationKey768(hello[pqClientEK:pqClientX255])
	if err != nil {
		return nil, err
	}
	classical, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	x25519, err := pqECDH(classical, hello[pqClientX255:pqClientRand])
	if err != nil {
		return nil, err
	}
	defer clear(x25519)
	kemSecret, ciphertext := kem.Encapsulate()
	defer clear(kemSecret)

	var response [pqServerSize]byte
	response[0] = auth.version
	copy(response[pqServerCT:pqServerX255], ciphertext)
	copy(response[pqServerX255:pqServerRand], classical.PublicKey().Bytes())
	if _, err := rand.Read(response[pqServerRand:pqServerBLS]); err != nil {
		return nil, err
	}
	copy(response[pqServerBLS:], auth.public)
	th1 := auth.transcript(hello, response[:])
	signature, err := auth.signature("server", th1)
	if err != nil {
		return nil, err
	}
	th2 := pqTranscript(th1, signature[2:])
	session, err := newPQSession(kemSecret, x25519, hello[pqClientRand:pqClientHas], response[pqServerRand:pqServerBLS], th2, auth.label, false)
	if err != nil {
		return nil, err
	}
	body := append(response[:], signature...)
	if err := writePQPacket(conn, pqHeader(pqMagic, uint32(len(body))), body); err != nil {
		return nil, err
	}
	finish, err := session.receive.receiveFinish(conn, 2, 2+auth.maxSigLen)
	if err != nil {
		return nil, err
	}
	peerMLDSA, err := auth.verify(peerKey, "client", th2, finish)
	if err != nil {
		return nil, err
	}
	auth.bindSession(session, peerKey, peerMLDSA)
	if err := session.send.sendFinish(conn, nil); err != nil {
		return nil, err
	}
	return session, nil
}

func pqECDH(key *ecdh.PrivateKey, encoded []byte) ([]byte, error) {
	peer, err := ecdh.X25519().NewPublicKey(encoded)
	if err != nil {
		return nil, err
	}
	return key.ECDH(peer)
}
