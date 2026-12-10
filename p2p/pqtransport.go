package p2p

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"time"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/p2p/enode"
	"golang.org/x/crypto/sha3"
)

// PQTransportConfig carries the independent node identity and network domain
// for devp2p over mutually authenticated TLS.
type PQTransportConfig struct {
	Key         *mldsa.PrivateKey
	Domain      common.Hash
	AllowLegacy bool // keep the legacy identity during a scheduled transition
}

// PQNodeID derives the devp2p node ID from its authenticated ML-DSA key.
func PQNodeID(key *mldsa.PublicKey) enode.ID {
	return enode.ID(crypto.Keccak256Hash(key.Bytes()))
}

func (cfg *PQTransportConfig) tlsConfig() (*tls.Config, error) {
	if cfg.Key == nil || cfg.Key.PublicKey().Parameters() != mldsa.MLDSA44() || cfg.Domain == (common.Hash{}) {
		return nil, errors.New("PQ transport requires an ML-DSA-44 key and network domain")
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, cfg.Key.PublicKey(), cfg.Key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:             []string{"cph-devp2p-pq/1/" + cfg.Domain.Hex()},
		SessionTicketsDisabled: true,
		Certificates:           []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: cfg.Key}},
	}, nil
}

func (t *rlpx) doPQEncHandshake(base *tls.Config, dial *enode.Node) (id enode.ID, err error) {
	defer func() {
		if err != nil {
			rlpxFailedHandshakes.Inc(1)
		}
	}()
	cfg := base.Clone()
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if state.NegotiatedProtocol != cfg.NextProtos[0] || state.CurveID != tls.X25519MLKEM768 ||
			state.DidResume || len(state.PeerCertificates) != 1 {
			return errors.New("unexpected PQ transport negotiation")
		}
		cert := state.PeerCertificates[0]
		key, ok := cert.PublicKey.(*mldsa.PublicKey)
		if !ok || key.Parameters() != mldsa.MLDSA44() || cert.SignatureAlgorithm != x509.MLDSA44 {
			return errors.New("PQ transport peer requires an ML-DSA-44 identity")
		}
		id = PQNodeID(key)
		if dial != nil && dial.ID() != id {
			return DiscUnexpectedIdentity
		}
		// TLS CertificateVerify proves possession of this key. Peer trust is
		// based on the dialed node ID rather than Web PKI names.
		return nil
	}
	var conn *tls.Conn
	if dial != nil {
		cfg.InsecureSkipVerify = true // VerifyConnection checks the pinned identity.
		conn = tls.Client(t.fd, cfg)
	} else {
		cfg.ClientAuth = tls.RequireAnyClientCert
		conn = tls.Server(t.fd, cfg)
	}
	if err := conn.Handshake(); err != nil {
		return id, err
	}
	state := conn.ConnectionState()
	keys, err := state.ExportKeyingMaterial("CPH-devp2p-PQ-frames-v1", nil, 160)
	if err != nil {
		return id, err
	}
	defer clear(keys)
	sendKey, receiveKey := keys[:32], keys[32:64]
	sendSeed, receiveSeed := keys[96:128], keys[128:]
	if dial == nil {
		sendKey, receiveKey = receiveKey, sendKey
		sendSeed, receiveSeed = receiveSeed, sendSeed
	}
	egress, ingress := sha3.NewLegacyKeccak256(), sha3.NewLegacyKeccak256()
	egress.Write(sendSeed)
	ingress.Write(receiveSeed)
	frames := newRLPXFrameRW(conn, secrets{AES: sendKey, MAC: keys[64:96], EgressMAC: egress, IngressMAC: ingress})
	recvCipher, err := aes.NewCipher(receiveKey)
	if err != nil {
		return id, err
	}
	frames.dec = cipher.NewCTR(recvCipher, make([]byte, aes.BlockSize))
	t.rw = frames
	t.pqHybrid = true
	t.pqIdentity = true
	rlpxHybridHandshakes.Inc(1)
	return id, nil
}
