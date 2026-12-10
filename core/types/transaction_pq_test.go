package types

import (
	"bytes"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"math/big"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/rlp"
)

func TestPQTransactionEncodingAndSender(t *testing.T) {
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, creation := range []bool{false, true} {
		name := "call"
		if creation {
			name = "creation"
		}
		t.Run(name, func(t *testing.T) {
			chainID, price, value := big.NewInt(16166), big.NewInt(2), big.NewInt(12345)
			to := common.Address{19: 1}
			input := []byte{0, 1, 2}
			unsigned := NewTransaction(17, to, value, 400000, price, input)
			var destination []byte = to.Bytes()
			if creation {
				unsigned = NewContractCreation(17, value, 400000, price, input)
				destination = nil
			}
			tx, err := SignPQTransaction(unsigned, chainID, key)
			if err != nil {
				t.Fatal(err)
			}
			if !tx.Protected() || tx.Type() != PQTxType || tx.IsPQ() == unsigned.IsPQ() || (tx.To() == nil) != creation {
				t.Fatal("wrong transaction type, protection, or destination")
			}
			param, public, sig := tx.PQSignatureFields()
			signingFields := []interface{}{chainID, uint64(17), price, uint64(400000), destination, value, input, uint8(2), public}
			unsignedWire, err := rlp.EncodeToBytes(signingFields)
			if err != nil {
				t.Fatal(err)
			}
			digest := crypto.Keccak256([]byte{0x50}, unsignedWire)
			if param != 2 || mldsa.Verify(key.PublicKey(), digest, sig, &mldsa.Options{Context: "CPH-PQTX-v1"}) != nil {
				t.Fatal("independent signature input did not verify")
			}
			payload, err := rlp.EncodeToBytes(append(signingFields, sig))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := tx.MarshalBinary()
			if err != nil || !bytes.Equal(raw, append([]byte{0x50}, payload...)) || tx.Hash() != crypto.Keccak256Hash(raw) {
				t.Fatalf("raw encoding or hash differs from the protocol: %v", err)
			}
			wrapped, err := rlp.EncodeToBytes(tx)
			if err != nil {
				t.Fatal(err)
			}
			kind, contents, rest, err := rlp.Split(wrapped)
			if err != nil || kind != rlp.String || len(rest) != 0 || !bytes.Equal(contents, raw) ||
				int(tx.Size()) != len(wrapped) || !bytes.Equal((Transactions{tx}).GetRlp(0), raw) {
				t.Fatalf("incorrect block, wire size, or trie representation: %v", err)
			}
			legacy := unsigned
			mixed, err := rlp.EncodeToBytes(Transactions{legacy, tx})
			if err != nil {
				t.Fatal(err)
			}
			var blockBody Transactions
			if err := rlp.DecodeBytes(mixed, &blockBody); err != nil || len(blockBody) != 2 ||
				blockBody[0].IsPQ() || blockBody[1].Hash() != tx.Hash() {
				t.Fatalf("mixed transaction list did not round-trip: %v", err)
			}
			signer := NewEIP155Signer(chainID)
			want := common.BytesToAddress(crypto.Keccak256([]byte("CPH-PQ-ADDR-v1"), []byte{2}, public)[12:])
			got, err := Sender(signer, tx)
			if err != nil || got != want {
				t.Fatalf("sender %v, want %v: %v", got, want, err)
			}
			chainID.SetInt64(16167)
			if _, err := Sender(NewEIP155Signer(chainID), tx); !errors.Is(err, ErrInvalidChainId) {
				t.Fatalf("replayed transaction after sender cache was populated: %v", err)
			}
			if _, err := Sender(HomesteadSigner{}, tx); !errors.Is(err, ErrTxTypeNotSupported) {
				t.Fatalf("legacy signer accepted typed transaction: %v", err)
			}
			public[0] ^= 0x80
			sig[0] ^= 0x80
			if got, err := Sender(signer, tx); err != nil || got != want {
				t.Fatalf("mutated copies changed the signed transaction: %v", err)
			}
			message, err := tx.AsMessage(signer)
			if err != nil {
				t.Fatal(err)
			}
			message.Data()[0] ^= 0x80
			message.Value().SetInt64(0)
			if message.To() != nil {
				*message.To() = common.Address{}
			}
			if wire, err := tx.MarshalBinary(); err != nil || !bytes.Equal(wire, raw) {
				t.Fatalf("modified execution message changed the signed transaction: %v", err)
			}
			encoded, err := json.Marshal(tx)
			if err != nil {
				t.Fatal(err)
			}
			var decoded Transaction
			if err := json.Unmarshal(encoded, &decoded); err != nil || decoded.Hash() != tx.Hash() {
				t.Fatalf("typed JSON did not round-trip: %v", err)
			}
			legacyRaw, err := legacy.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if err := decoded.UnmarshalBinary(legacyRaw); err != nil || decoded.IsPQ() || decoded.Hash() != legacy.Hash() {
				t.Fatalf("legacy decode retained typed data or cache: %v", err)
			}
			if err := decoded.UnmarshalBinary(raw); err != nil || decoded.Hash() != tx.Hash() {
				t.Fatalf("binary decode retained old transaction data: %v", err)
			}
			if err := decoded.UnmarshalBinary(wrapped); !errors.Is(err, ErrTxTypeNotSupported) {
				t.Fatalf("raw RPC accepted an enclosing RLP string: %v", err)
			}
			if got := tx.ChainId().Int64(); got != 16166 {
				t.Fatalf("caller mutated the bound chain ID: %d", got)
			}
		})
	}
}

func TestPQTransactionRejectsMalformedOrChangedFields(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	chainID := big.NewInt(16166)
	tx, err := SignPQTransaction(NewTransaction(0, common.Address{19: 1}, big.NewInt(1), 400000, big.NewInt(1), nil), chainID, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		edit    func(*pqTxPayload)
		invalid bool
	}{
		{"chain ID missing", func(p *pqTxPayload) { p.ChainID = new(big.Int) }, true},
		{"integer too large", func(p *pqTxPayload) { p.Value = new(big.Int).Lsh(big.NewInt(1), 256) }, true},
		{"other parameter", func(p *pqTxPayload) { p.ParamID++ }, true},
		{"changed gas price", func(p *pqTxPayload) { p.Price = big.NewInt(2) }, false},
		{"changed gas limit", func(p *pqTxPayload) { p.Gas++ }, false},
		{"changed value", func(p *pqTxPayload) { p.Value = big.NewInt(2) }, false},
		{"changed payload", func(p *pqTxPayload) { p.Input = []byte{1} }, false},
		{"changed nonce", func(p *pqTxPayload) { p.Nonce++ }, false},
		{"changed recipient", func(p *pqTxPayload) { p.To = &common.Address{19: 2} }, false},
		{"changed signature", func(p *pqTxPayload) { p.Sig[0] ^= 1 }, false},
		{"changed public key", func(p *pqTxPayload) { p.Public[0] ^= 1 }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := tx.pqPayload()
			tc.edit(&payload)
			raw, err := encodeTypedPayload(PQTxType, payload)
			if err != nil {
				t.Fatal(err)
			}
			var decoded Transaction
			err = decoded.UnmarshalBinary(raw)
			if tc.invalid {
				if !errors.Is(err, ErrInvalidPQTx) {
					t.Fatalf("incorrect fields accepted: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Sender(NewEIP155Signer(chainID), &decoded); err == nil {
				t.Fatal("modified signed fields verified")
			}
		})
	}
	raw, err := tx.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{{0x51}, {0x50}, raw[:len(raw)-1], append(bytes.Clone(raw), 0x80)} {
		var decoded Transaction
		if err := decoded.UnmarshalBinary(invalid); err == nil {
			t.Fatal("malformed typed envelope accepted")
		}
	}
}

func TestPQReceiptEncoding(t *testing.T) {
	legacy := NewReceipt(nil, false, 21000)
	typed := NewReceipt(nil, false, 319776)
	typed.Type = PQTxType
	list := Receipts{legacy, typed}
	legacyRaw, err := rlp.EncodeToBytes(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(legacyRaw, list.GetRlp(0)) || list.GetRlp(1)[0] != 0x50 {
		t.Fatal("incorrect receipt trie type prefix")
	}
	wire, err := rlp.EncodeToBytes(list)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Receipts
	if err := rlp.DecodeBytes(wire, &decoded); err != nil || len(decoded) != 2 || decoded[0].Type != LegacyTxType ||
		!bytes.Equal(decoded.GetRlp(1), list.GetRlp(1)) {
		t.Fatalf("mixed receipt packet did not round-trip: %v", err)
	}
	stored, err := rlp.EncodeToBytes((*ReceiptForStorage)(typed))
	if err != nil {
		t.Fatal(err)
	}
	var storage ReceiptForStorage
	if err := rlp.DecodeBytes(stored, &storage); err != nil || storage.Type != PQTxType || storage.CumulativeGasUsed != typed.CumulativeGasUsed {
		t.Fatalf("typed disk receipt did not round-trip: %v", err)
	}

	config := *params.AllEthashProtocolChanges
	config.ChainID = big.NewInt(16166)
	if err := (Receipts{typed}).DeriveFields(&config, common.Hash{}, 0,
		Transactions{NewTransaction(0, common.Address{}, nil, 21000, nil, nil)}); err == nil {
		t.Fatal("typed receipt matched with legacy transaction")
	}
}

func TestPQMigrationProofAndEnvelope(t *testing.T) {
	chainID := big.NewInt(16166)
	legacyKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	destinationKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	destination := pqAddress(destinationKey.PublicKey().Bytes())
	proof, err := SignPQMigrationProof(chainID, destination, common.Hash{1}, legacyKey)
	if err != nil {
		t.Fatal(err)
	}
	source, err := PQMigrationSource(proof)
	if err != nil || source != crypto.PubkeyToAddress(legacyKey.PublicKey) {
		t.Fatalf("migration source: %s (%v)", source, err)
	}
	commitment, err := PQMigrationCommitment(destination, proof)
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Clone(proof)
	changed[len(changed)-2] ^= 0x01
	other, err := PQMigrationCommitment(destination, changed)
	if err != nil || other == commitment {
		t.Fatalf("precommit did not bind the exact signature: %v", err)
	}
	if err := verifyMigrationProof(chainID, destination, changed); !errors.Is(err, ErrInvalidMigrationProof) {
		t.Fatalf("modified proof verified: %v", err)
	}
	for _, copy := range []struct {
		id      *big.Int
		address common.Address
	}{
		{big.NewInt(16167), destination},
		{chainID, common.Address{1}},
	} {
		if err := verifyMigrationProof(copy.id, copy.address, proof); !errors.Is(err, ErrInvalidMigrationProof) {
			t.Fatalf("proof verified for a different chain or destination: %v", err)
		}
	}
	// The recovery ID and S encoding must be canonical, including in a proof
	// that represents the same classical key and message.
	highS := bytes.Clone(proof)
	sig := highS[len(proof)-legacySignatureSize:]
	s := new(big.Int).SetBytes(sig[32:64])
	new(big.Int).Sub(legacyKey.Curve.Params().N, s).FillBytes(sig[32:64])
	sig[64] ^= 1
	if err := verifyMigrationProof(chainID, destination, highS); !errors.Is(err, ErrInvalidMigrationProof) {
		t.Fatalf("malleable ECDSA proof was accepted: %v", err)
	}
	commit, err := SignPQMigrationCommit(chainID, 0, 420000, big.NewInt(1), commitment, destinationKey)
	if err != nil {
		t.Fatal(err)
	}
	reveal, err := SignPQMigrationReveal(chainID, 1, 420000, big.NewInt(1), proof, destinationKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tx := range []*Transaction{commit, reveal} {
		raw, err := tx.MarshalBinary()
		if err != nil || !tx.IsPQ() || raw[0] != tx.Type() || (tx.Type() != PQCommitTxType && tx.Type() != PQRevealTxType) {
			t.Fatalf("invalid typed envelope: %v", err)
		}
		var decoded Transaction
		if err := decoded.UnmarshalBinary(raw); err != nil || decoded.Hash() != tx.Hash() {
			t.Fatalf("typed binary changed during round-trip: %v", err)
		}
		if from, err := Sender(NewEIP155Signer(chainID), &decoded); err != nil || from != destination {
			t.Fatalf("migration fee payer: %v (%v)", from, err)
		}
		payload := tx.pqPayload()
		payload.To = &common.Address{1}
		if wire, err := encodeTypedPayload(tx.Type(), &payload); err != nil {
			t.Fatal(err)
		} else if err := decoded.UnmarshalBinary(wire); !errors.Is(err, ErrInvalidPQTx) {
			t.Fatalf("migration transaction accepted an arbitrary call target: %v", err)
		}
		raw[0] = PQTxType // Both migration payloads also have the shape of an ordinary PQ call.
		if err := decoded.UnmarshalBinary(raw); err != nil {
			t.Fatal(err)
		}
		if _, err := Sender(NewEIP155Signer(chainID), &decoded); !errors.Is(err, ErrInvalidPQSignature) {
			t.Fatalf("migration signature was reusable as an ordinary call: %v", err)
		}
		encoded, err := json.Marshal(tx)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(encoded, &decoded); err != nil || decoded.Type() != tx.Type() || decoded.Hash() != tx.Hash() {
			t.Fatalf("migration JSON did not round-trip: %v", err)
		}
	}
}
