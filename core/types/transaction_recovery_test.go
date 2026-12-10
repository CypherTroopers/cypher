package types

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"math/big"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/params"
)

func TestPQRecoveryEncodingAndActivation(t *testing.T) {
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{92}, 32))
	if err != nil {
		t.Fatal(err)
	}
	chainID := big.NewInt(16166)
	source := common.Address{0: 0xab, 19: 0xcd}
	tx, err := SignPQMigrationRecovery(chainID, 7, 420000, big.NewInt(1), source, key)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := tx.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	var restored Transaction
	if err := restored.UnmarshalBinary(encoded); err != nil {
		t.Fatal(err)
	}
	owner, err := PQAddress(key.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if sender, err := Sender(NewEIP155Signer(chainID), &restored); err != nil || sender != owner || restored.Type() != PQRecoverTxType {
		t.Fatalf("recovery sender or type: %x %x %v", sender, restored.Type(), err)
	}
	if got, err := PQMigrationDebitSource(restored.Type(), restored.Data()); err != nil || got != source {
		t.Fatalf("recovery source: %x %v", got, err)
	}
	mutated := restored.pqPayload()
	mutated.Input = append([]byte(nil), mutated.Input...)
	mutated.Input[0] ^= 1
	bad, err := encodeTypedPayload(PQRecoverTxType, mutated)
	if err != nil {
		t.Fatal(err)
	}
	if err := restored.UnmarshalBinary(bad); err != nil {
		t.Fatal(err)
	}
	if _, err := Sender(NewEIP155Signer(chainID), &restored); !errors.Is(err, ErrInvalidPQSignature) {
		t.Fatalf("recovery signature did not bind source: %v", err)
	}
	for _, size := range []int{0, 19, 21, 162} {
		mutated.Input = make([]byte, size)
		bad, err = encodeTypedPayload(PQRecoverTxType, mutated)
		if err != nil {
			t.Fatal(err)
		}
		if err := restored.UnmarshalBinary(bad); !errors.Is(err, ErrInvalidPQTx) {
			t.Errorf("accepted source length %d: %v", size, err)
		}
	}
	config := &params.ChainConfig{PQTxBlock: big.NewInt(10), PQDefaultBlock: big.NewInt(20), PQRetireLegacyBlock: big.NewInt(30)}
	for _, test := range []struct {
		height int64
		want   error
	}{
		{9, ErrPQTxNotActive}, {10, ErrMigrationRecoverEarly}, {19, ErrMigrationRecoverEarly},
		{20, nil}, {21, nil}, {29, nil}, {30, nil}, {31, nil},
	} {
		if err := CheckTransactionType(config, big.NewInt(test.height), PQRecoverTxType); !errors.Is(err, test.want) {
			t.Errorf("recovery at %d: %v, want %v", test.height, err, test.want)
		}
	}
}
