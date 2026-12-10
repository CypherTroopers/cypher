package core

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"math/big"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/rlp"
)

func TestPQMigrationRecoversLaterDepositsWithBoundPQOwner(t *testing.T) {
	config, st, key, destination, legacy, proof, commitment := migrationTestAccounts(t)
	config.PQRetireLegacyBlock = big.NewInt(20)
	source := crypto.PubkeyToAddress(legacy.PublicKey)
	registry := types.PQMigrationRegistryAddress()
	beneficiary := common.Address{0: 0xaa}
	price := big.NewInt(1)
	apply := func(height int64, tx *types.Transaction, want error) *types.Receipt {
		t.Helper()
		header := &types.Header{Number: big.NewInt(height), Difficulty: big.NewInt(1), GasLimit: 1000000}
		gp := new(GasPool).AddGas(header.GasLimit)
		var used uint64
		beforeSource := new(big.Int).Set(st.GetBalance(source))
		beforeOwner := new(big.Int).Set(st.GetBalance(destination))
		beforeNonce := st.GetNonce(destination)
		st.Prepare(tx.Hash(), common.Hash{}, 0)
		receipt, err := ApplyTransaction(config, nil, &beneficiary, gp, st, header, tx, &used, vm.Config{})
		if !errors.Is(err, want) {
			t.Fatalf("type %x at %d: %v, want %v", tx.Type(), height, err, want)
		}
		if want != nil {
			if receipt != nil || used != 0 || gp.Gas() != header.GasLimit ||
				st.GetBalance(source).Cmp(beforeSource) != 0 || st.GetBalance(destination).Cmp(beforeOwner) != 0 ||
				st.GetNonce(destination) != beforeNonce {
				t.Fatal("rejected recovery changed state or consumed gas")
			}
		} else if receipt.Status != types.ReceiptStatusSuccessful || receipt.Type != tx.Type() {
			t.Fatalf("unexpected receipt: %#v", receipt)
		}
		return receipt
	}
	commit, err := types.SignPQMigrationCommit(config.ChainID, 0, 420000, price, commitment, key)
	if err != nil {
		t.Fatal(err)
	}
	apply(10, commit, nil)
	recovery, err := types.SignPQMigrationRecovery(config.ChainID, 1, 420000, price, source, key)
	if err != nil {
		t.Fatal(err)
	}
	apply(12, recovery, types.ErrMigrationRecoverEarly)
	apply(13, recovery, ErrMigrationDestination)
	reveal, err := types.SignPQMigrationReveal(config.ChainID, 1, 420000, price, proof, key)
	if err != nil {
		t.Fatal(err)
	}
	beforeReveal := st.Copy()
	apply(13, reveal, nil)
	if got := st.GetState(registry, types.PQMigrationDestinationSlot(source)); got != types.PQMigrationDestinationValue(destination) {
		t.Fatalf("missing immutable migration owner: %x", got)
	}
	if beforeReveal.GetState(registry, types.PQMigrationDestinationSlot(source)) != (common.Hash{}) {
		t.Fatal("migration owner leaked into the preceding state")
	}

	otherKey, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{77}, 32))
	if err != nil {
		t.Fatal(err)
	}
	other, err := types.PQAddress(otherKey.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	st.SetBalance(other, big.NewInt(10000000))
	st.AddBalance(source, big.NewInt(700000))
	wrongOwner, err := types.SignPQMigrationRecovery(config.ChainID, 0, 420000, price, source, otherKey)
	if err != nil {
		t.Fatal(err)
	}
	otherBalance := new(big.Int).Set(st.GetBalance(other))
	apply(20, wrongOwner, ErrMigrationDestination)
	if st.GetNonce(other) != 0 || st.GetBalance(other).Cmp(otherBalance) != 0 {
		t.Fatal("wrong owner's failed claim changed its balance or nonce")
	}

	// Reveals have retired, but recovery authenticates only the existing PQ key.
	recovery, err = types.SignPQMigrationRecovery(config.ChainID, 2, 420000, price, source, key)
	if err != nil {
		t.Fatal(err)
	}
	before := new(big.Int).Set(st.GetBalance(destination))
	receipt := apply(20, recovery, nil)
	want := new(big.Int).Sub(new(big.Int).Add(before, big.NewInt(700000)), new(big.Int).SetUint64(receipt.GasUsed))
	if st.GetBalance(source).Sign() != 0 || st.GetBalance(destination).Cmp(want) != 0 || st.GetNonce(source) != 0 {
		t.Fatal("recovery moved the wrong balance or changed the old EOA nonce")
	}
	wire, err := rlp.EncodeToBytes(receipt)
	if err != nil {
		t.Fatal(err)
	}
	var decoded types.Receipt
	if err := rlp.DecodeBytes(wire, &decoded); err != nil || decoded.Type != types.PQRecoverTxType {
		t.Fatalf("recovery receipt round trip: %v, type %x", err, decoded.Type)
	}

	// A fresh transaction cannot charge the owner when there is nothing to claim.
	empty, err := types.SignPQMigrationRecovery(config.ChainID, 3, 420000, price, source, key)
	if err != nil {
		t.Fatal(err)
	}
	apply(21, empty, ErrMigrationEmpty)
	st.AddBalance(source, big.NewInt(1000000))
	apply(21, empty, nil)
	if st.GetState(registry, types.PQMigrationCompletedSlot(source)) != (common.Hash{31: 1}) ||
		st.GetState(registry, types.PQMigrationDestinationSlot(source)) != types.PQMigrationDestinationValue(destination) ||
		st.GetBalance(source).Sign() != 0 {
		t.Fatal("later recovery altered the permanent binding")
	}
	apply(21, empty, ErrMigrationEmpty)

	// A record without an explicit destination is never enough to authorize a claim.
	st.AddBalance(source, big.NewInt(1000000))
	st.SetState(registry, types.PQMigrationDestinationSlot(source), common.Hash{})
	missing, err := types.SignPQMigrationRecovery(config.ChainID, 4, 420000, price, source, key)
	if err != nil {
		t.Fatal(err)
	}
	apply(22, missing, ErrMigrationDestination)
}

func TestPQRecoveryBindingRejectsContractSources(t *testing.T) {
	config, st, key, owner := pqTestAccounts(t)
	config.PQDefaultBlock = big.NewInt(13)
	source := common.Address{0: 0xab}
	registry := types.PQMigrationRegistryAddress()
	st.SetState(registry, types.PQMigrationCompletedSlot(source), common.Hash{31: 1})
	st.SetState(registry, types.PQMigrationDestinationSlot(source), types.PQMigrationDestinationValue(owner))
	st.SetBalance(source, big.NewInt(1000000))
	st.SetCode(source, []byte{0})
	tx, err := types.SignPQMigrationRecovery(config.ChainID, 0, 420000, big.NewInt(1), source, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checkPQMigration(st, config, big.NewInt(13), tx.Type(), owner, tx.Data()); !errors.Is(err, ErrMigrationSource) {
		t.Fatalf("contract source accepted: %v", err)
	}
}

func TestPQRecoveryPoolRevalidatesOwnerAndForkOnReset(t *testing.T) {
	config, st, key, owner, legacy, _, _ := migrationTestAccounts(t)
	config.PQRetireLegacyBlock = big.NewInt(20)
	source := crypto.PubkeyToAddress(legacy.PublicKey)
	registry := types.PQMigrationRegistryAddress()
	st.SetState(registry, types.PQMigrationCompletedSlot(source), common.Hash{31: 1})
	st.SetState(registry, types.PQMigrationDestinationSlot(source), types.PQMigrationDestinationValue(owner))
	block := func(height int64) *types.Block {
		return types.NewBlockWithHeader(&types.Header{Number: big.NewInt(height), Difficulty: big.NewInt(1), GasLimit: 1000000})
	}
	chain := &pqTestChain{state: st}
	head := block(19)
	chain.head.Store(head)
	poolConfig := DefaultTxPoolConfig
	poolConfig.Journal = ""
	pool := NewTxPool(poolConfig, config, chain)
	defer pool.Stop()

	var transactions []*types.Transaction
	for _, nonce := range []uint64{0, 2} {
		tx, err := types.SignPQMigrationRecovery(config.ChainID, nonce, 420000, big.NewInt(1), source, key)
		if err != nil {
			t.Fatal(err)
		}
		transactions = append(transactions, tx)
	}
	add := func() {
		t.Helper()
		for _, tx := range transactions {
			if err := pool.AddLocal(tx); err != nil {
				t.Fatalf("recovery pool admission: %v", err)
			}
		}
		pending, queued := pool.Content()
		if len(pending[owner]) != 1 || len(queued[owner]) != 1 {
			t.Fatal("expected one pending and one queued recovery")
		}
	}
	assertRemoved := func() {
		t.Helper()
		for _, tx := range transactions {
			if pool.Has(tx.Hash()) {
				t.Fatal("reset retained an invalid recovery")
			}
		}
	}
	add()
	// A state rewind can remove the first reveal without crossing a fork.
	st.SetState(registry, types.PQMigrationDestinationSlot(source), common.Hash{})
	pool.ResetHead(head.Header())
	assertRemoved()
	if err := pool.AddLocal(transactions[0]); !errors.Is(err, ErrMigrationDestination) {
		t.Fatalf("missing ownership after reset: %v", err)
	}
	st.SetState(registry, types.PQMigrationDestinationSlot(source), types.PQMigrationDestinationValue(owner))
	pool.ResetHead(head.Header())
	add()

	// A competing recovery can consume the source balance at the same phase.
	st.SetBalance(source, new(big.Int))
	pool.ResetHead(head.Header())
	assertRemoved()
	st.SetBalance(source, big.NewInt(1000000))
	pool.ResetHead(head.Header())
	add()

	// Rewinding before P3 removes both pending and queued recovery envelopes.
	before := block(11)
	chain.head.Store(before)
	pool.ResetHead(before.Header())
	assertRemoved()
	if err := pool.AddLocal(transactions[0]); !errors.Is(err, types.ErrMigrationRecoverEarly) {
		t.Fatalf("recovery below P3 after rewind: %v", err)
	}
}
