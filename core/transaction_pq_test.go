package core

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/mldsa"
	"errors"
	"math/big"
	"sync/atomic"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/state"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/event"
	"github.com/cypherium/cypher/params"
)

type pqTestChain struct {
	head   atomic.Pointer[types.Block]
	state  *state.StateDB
	events event.Feed
}

func (c *pqTestChain) CurrentBlock() *types.Block { return c.head.Load() }
func (c *pqTestChain) GetBlock(hash common.Hash, number uint64) *types.Block {
	if head := c.CurrentBlock(); head.Hash() == hash && head.NumberU64() == number {
		return head
	}
	return nil
}
func (c *pqTestChain) StateAt(common.Hash) (*state.StateDB, error) { return c.state.Copy(), nil }
func (c *pqTestChain) SubscribeChainHeadEvent(ch chan<- ChainHeadEvent) event.Subscription {
	return c.events.Subscribe(ch)
}

func pqTestAccounts(t *testing.T) (*params.ChainConfig, *state.StateDB, *mldsa.PrivateKey, common.Address) {
	t.Helper()
	config := *params.AllEthashProtocolChanges
	config.ChainID = big.NewInt(16166)
	config.PQTxBlock = big.NewInt(10)
	db := rawdb.NewMemoryDatabase()
	t.Cleanup(func() { db.Close() })
	st, err := state.New(common.Hash{}, state.NewDatabase(db), nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{25}, 32))
	if err != nil {
		t.Fatal(err)
	}
	sender, err := types.PQAddress(key.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	st.SetBalance(sender, big.NewInt(10000000))
	return &config, st, key, sender
}

func TestPQTransactionAtForkChargesNativeGas(t *testing.T) {
	config, statedb, key, sender := pqTestAccounts(t)
	beneficiary, recipient := common.Address{19: 1}, common.Address{19: 2}
	// Avoid the Istanbul precompile range for the plain value transfer.
	recipient[0] = 1
	const gas = 298776
	gasPool := new(GasPool).AddGas(1000000)
	header := &types.Header{Number: big.NewInt(9), Difficulty: big.NewInt(1), GasLimit: 1000000}
	var gasUsed uint64
	startBalance := new(big.Int).Set(statedb.GetBalance(sender))
	makeTx := func(limit uint64) *types.Transaction {
		t.Helper()
		params := types.NewTransaction(0, recipient, big.NewInt(777), limit, big.NewInt(2), nil)
		tx, err := types.SignPQTransaction(params, config.ChainID, key)
		if err != nil {
			t.Fatal(err)
		}
		return tx
	}
	valid := makeTx(gas)
	if _, err := ApplyTransaction(config, nil, &beneficiary, gasPool, statedb, header, valid, &gasUsed, vm.Config{}); !errors.Is(err, types.ErrPQTxNotActive) {
		t.Fatalf("pre-fork transaction: %v", err)
	}
	header.Number = big.NewInt(10)
	if _, err := ApplyTransaction(config, nil, &beneficiary, gasPool, statedb, header, makeTx(gas-1), &gasUsed, vm.Config{}); !errors.Is(err, ErrIntrinsicGas) {
		t.Fatalf("intrinsic gas underpayment: %v", err)
	}
	if statedb.GetNonce(sender) != 0 || gasPool.Gas() != 1000000 ||
		statedb.GetBalance(sender).Cmp(startBalance) != 0 || gasUsed != 0 {
		t.Fatal("rejected transactions changed the account or block gas")
	}
	receipt, err := ApplyTransaction(config, nil, &beneficiary, gasPool, statedb, header, valid, &gasUsed, vm.Config{})
	if err != nil || receipt.Status != types.ReceiptStatusSuccessful || receipt.Type != types.PQTxType ||
		receipt.GasUsed != gas || gasUsed != gas || gasPool.Gas() != 1000000-gas {
		t.Fatalf("unexpected execution or gas result: %v, %v", receipt, err)
	}
	if statedb.GetNonce(sender) != 1 || statedb.GetBalance(recipient).Int64() != 777 ||
		statedb.GetBalance(beneficiary).Int64() != 2*gas ||
		statedb.GetBalance(sender).Int64() != startBalance.Int64()-2*gas-777 {
		t.Fatal("nonce, fee or transfer did not come from the PQ account")
	}
}

func TestPQPoolActivationAndRewind(t *testing.T) {
	config, st, key, sender := pqTestAccounts(t)
	block := func(height int64) *types.Block {
		return types.NewBlockWithHeader(&types.Header{Number: big.NewInt(height), Difficulty: big.NewInt(1), GasLimit: 1000000})
	}
	pre, activationParent := block(8), block(9)
	chain := &pqTestChain{state: st}
	chain.head.Store(pre)
	poolConfig := DefaultTxPoolConfig
	poolConfig.Journal = ""
	pool := NewTxPool(poolConfig, config, chain)
	defer pool.Stop()

	makeTx := func(nonce uint64, gas uint64, data []byte) *types.Transaction {
		t.Helper()
		tx, err := types.SignPQTransaction(types.NewTransaction(nonce, common.Address{0: 1}, nil, gas, big.NewInt(1), data), config.ChainID, key)
		if err != nil {
			t.Fatal(err)
		}
		return tx
	}
	pending := makeTx(0, 298776, nil)
	queued := makeTx(2, 298776, nil)
	if err := pool.AddLocal(pending); !errors.Is(err, types.ErrPQTxNotActive) {
		t.Fatalf("pool admitted PQ transaction too early: %v", err)
	}
	chain.head.Store(activationParent)
	pool.ResetHead(activationParent.Header())
	if err := pool.AddLocal(makeTx(0, 298775, nil)); !errors.Is(err, ErrIntrinsicGas) {
		t.Fatalf("pool did not charge signature gas: %v", err)
	}
	if err := pool.AddLocal(makeTx(0, 1000000, make([]byte, 64*1024))); !errors.Is(err, ErrOversizedData) {
		t.Fatalf("pool accepted an oversized wire transaction: %v", err)
	}
	for _, tx := range []*types.Transaction{pending, queued} {
		if err := pool.AddLocal(tx); err != nil {
			t.Fatalf("pool rejected valid PQ transaction at activation: %v", err)
		}
	}
	p, q := pool.Content()
	if len(p[sender]) != 1 || len(q[sender]) != 1 || pool.Nonce(sender) != 1 {
		t.Fatal("pool did not use the PQ sender nonce for promotion")
	}
	chain.head.Store(pre)
	// Model an explicit rewind where the former head has already been removed.
	pool.mu.Lock()
	pool.Reset(activationParent.Header(), pre.Header())
	pool.mu.Unlock()
	if pool.Has(pending.Hash()) || pool.Has(queued.Hash()) || pool.Nonce(sender) != 0 {
		t.Fatal("rewind left unsupported transactions in the pool")
	}
	if err := pool.AddLocal(pending); !errors.Is(err, types.ErrPQTxNotActive) {
		t.Fatalf("pool still accepts PQ transactions below the fork: %v", err)
	}
}

func migrationTestAccounts(t *testing.T) (*params.ChainConfig, *state.StateDB, *mldsa.PrivateKey, common.Address, *ecdsa.PrivateKey, []byte, common.Hash) {
	t.Helper()
	config, st, key, destination := pqTestAccounts(t)
	config.PQDefaultBlock = big.NewInt(13)
	config.PQMigrationDelayBlocks = 3
	legacy, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	st.SetBalance(crypto.PubkeyToAddress(legacy.PublicKey), big.NewInt(2000000))
	proof, err := types.SignPQMigrationProof(config.ChainID, destination, common.Hash{1, 2, 3}, legacy)
	if err != nil {
		t.Fatal(err)
	}
	commitment, err := types.PQMigrationCommitment(destination, proof)
	if err != nil {
		t.Fatal(err)
	}
	return config, st, key, destination, legacy, proof, commitment
}

func TestPQMigrationStateTransition(t *testing.T) {
	config, st, key, destination, legacy, proof, commitment := migrationTestAccounts(t)
	source := crypto.PubkeyToAddress(legacy.PublicKey)
	st.SetNonce(source, 5) // A previously used ECDSA account keeps its nonce.
	sourceBalance := new(big.Int).Set(st.GetBalance(source))
	beneficiary := common.Address{19: 3}
	registry := types.PQMigrationRegistryAddress()
	slot := types.PQMigrationCommitSlot(destination, commitment)
	price := big.NewInt(1)
	commit, err := types.SignPQMigrationCommit(config.ChainID, 0, 420000, price, commitment, key)
	if err != nil {
		t.Fatal(err)
	}
	reveal, err := types.SignPQMigrationReveal(config.ChainID, 1, 420000, price, proof, key)
	if err != nil {
		t.Fatal(err)
	}
	apply := func(number int64, tx *types.Transaction, wantErr error) *types.Receipt {
		t.Helper()
		header := &types.Header{Number: big.NewInt(number), Difficulty: big.NewInt(1), GasLimit: 1000000}
		gp := new(GasPool).AddGas(header.GasLimit)
		var used uint64
		before := new(big.Int).Set(st.GetBalance(destination))
		fromNonce := st.GetNonce(destination)
		st.Prepare(tx.Hash(), common.Hash{}, 0)
		receipt, err := ApplyTransaction(config, nil, &beneficiary, gp, st, header, tx, &used, vm.Config{})
		if !errors.Is(err, wantErr) {
			t.Fatalf("apply %x at %d: %v, want %v", tx.Type(), number, err, wantErr)
		}
		if wantErr != nil {
			if gp.Gas() != header.GasLimit || receipt != nil || st.GetNonce(destination) != fromNonce ||
				st.GetBalance(destination).Cmp(before) != 0 || used != 0 {
				t.Fatal("rejected migration changed the fee payer or block gas")
			}
			return nil
		}
		if receipt.Type != tx.Type() || receipt.Status != types.ReceiptStatusSuccessful || receipt.GasUsed != used {
			t.Fatalf("unexpected migration receipt: %#v", receipt)
		}
		return receipt
	}

	apply(9, commit, types.ErrPQTxNotActive)
	apply(12, reveal, types.ErrMigrationRevealEarly)
	st.SetCode(registry, []byte{0})
	apply(11, commit, ErrMigrationRegistryCode)
	st.SetCode(registry, nil)
	commitReceipt := apply(11, commit, nil)
	if st.GetState(registry, slot).Big().Int64() != 12 || st.GetNonce(registry) == 0 ||
		st.GetBalance(source).Cmp(sourceBalance) != 0 {
		t.Fatal("commitment failed to survive finalization or touched the source's funds")
	}
	repeatedCommit, err := types.SignPQMigrationCommit(config.ChainID, 1, 420000, price, commitment, key)
	if err != nil {
		t.Fatal(err)
	}
	apply(12, repeatedCommit, ErrMigrationDuplicate)
	apply(13, repeatedCommit, types.ErrMigrationCommitEnd)
	apply(13, reveal, ErrMigrationImmature)

	// A copied commitment belongs to the PQ sender that posted it.
	other, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	otherAddress, err := types.PQAddress(other.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	st.SetState(registry, types.PQMigrationCommitSlot(otherAddress, commitment), common.BigToHash(big.NewInt(12)))
	st.SetState(registry, slot, common.Hash{})
	apply(14, reveal, ErrMigrationUncommitted)
	st.SetState(registry, slot, common.BigToHash(big.NewInt(14))) // Made at the freeze height.
	apply(16, reveal, ErrMigrationUncommitted)
	st.SetState(registry, slot, common.BigToHash(big.NewInt(12)))

	legacyTx, err := types.SignTx(types.NewTransaction(5, destination, big.NewInt(1), 21000, price, nil), types.NewEIP155Signer(config.ChainID), legacy)
	if err != nil {
		t.Fatal(err)
	}
	apply(13, legacyTx, types.ErrLegacyTxFrozen)
	st.SetCode(source, []byte{0})
	apply(14, reveal, ErrMigrationSource)
	st.SetCode(source, nil)
	revealReceipt := apply(14, reveal, nil)
	actualFee := new(big.Int).SetUint64(commitReceipt.GasUsed + revealReceipt.GasUsed)
	expected := new(big.Int).Sub(new(big.Int).Add(big.NewInt(10000000), sourceBalance), actualFee)
	if st.GetBalance(source).Sign() != 0 || st.GetNonce(source) != 5 || st.GetBalance(destination).Cmp(expected) != 0 ||
		st.GetBalance(beneficiary).Cmp(actualFee) != 0 || st.GetNonce(destination) != 2 ||
		st.GetState(registry, slot) != (common.Hash{}) ||
		st.GetState(registry, types.PQMigrationCompletedSlot(source)) != (common.Hash{31: 1}) {
		t.Fatal("reveal transferred an incorrect balance, charged the source, or failed to consume the commitment")
	}
	replay, err := types.SignPQMigrationReveal(config.ChainID, 2, 420000, price, proof, key)
	if err != nil {
		t.Fatal(err)
	}
	apply(15, replay, ErrMigrationCompleted)
}

func TestPQMigrationPoolAtFreezeAndRewind(t *testing.T) {
	config, st, key, destination, legacy, proof, commitment := migrationTestAccounts(t)
	config.PQRetireLegacyBlock = big.NewInt(20)
	block := func(height int64) *types.Block {
		return types.NewBlockWithHeader(&types.Header{Number: big.NewInt(height), Difficulty: big.NewInt(1), GasLimit: 1000000})
	}
	pre, freezeParent := block(11), block(12)
	chain := &pqTestChain{state: st}
	chain.head.Store(pre)
	poolConfig := DefaultTxPoolConfig
	poolConfig.Journal = ""
	pool := NewTxPool(poolConfig, config, chain)
	defer pool.Stop()

	price := big.NewInt(1)
	commit, err := types.SignPQMigrationCommit(config.ChainID, 0, 420000, price, commitment, key)
	if err != nil {
		t.Fatal(err)
	}
	reveal, err := types.SignPQMigrationReveal(config.ChainID, 0, 420000, price, proof, key)
	if err != nil {
		t.Fatal(err)
	}
	legacyTx, err := types.SignTx(types.NewTransaction(2, destination, big.NewInt(1), 21000, price, nil), types.NewEIP155Signer(config.ChainID), legacy)
	if err != nil {
		t.Fatal(err)
	}
	for _, tx := range []*types.Transaction{commit, legacyTx} {
		if err := pool.AddLocal(tx); err != nil {
			t.Fatalf("pool before freeze: %v", err)
		}
	}
	if err := pool.AddLocal(reveal); !errors.Is(err, types.ErrMigrationRevealEarly) {
		t.Fatalf("mempool pre-freeze reveal: %v", err)
	}

	chain.head.Store(freezeParent)
	pool.ResetHead(freezeParent.Header())
	if pool.Has(commit.Hash()) || pool.Has(legacyTx.Hash()) {
		t.Fatal("pool still has a pre-freeze transaction")
	}
	if err := pool.AddLocal(reveal); !errors.Is(err, ErrMigrationUncommitted) {
		t.Fatalf("pool freeze accepted reveal without a commitment: %v", err)
	}
	registry := types.PQMigrationRegistryAddress()
	st.SetState(registry, types.PQMigrationCommitSlot(destination, commitment), common.BigToHash(big.NewInt(11)))
	pool.ResetHead(freezeParent.Header())
	if err := pool.AddLocal(reveal); err != nil {
		t.Fatalf("pool rejected the matured reveal: %v", err)
	}
	retireParent := block(19)
	chain.head.Store(retireParent)
	pool.ResetHead(retireParent.Header())
	if pool.Has(reveal.Hash()) {
		t.Fatal("retirement left the reveal in the pool")
	}
	if err := pool.AddLocal(reveal); !errors.Is(err, types.ErrMigrationRevealEnd) {
		t.Fatalf("pool accepted a reveal at retirement: %v", err)
	}
	if err := types.CheckTransactionType(config, big.NewInt(19), types.PQRevealTxType); err != nil {
		t.Fatalf("historical reveal invalidated: %v", err)
	}
	chain.head.Store(pre)
	pool.ResetHead(pre.Header())
	if pool.Has(reveal.Hash()) {
		t.Fatal("rewind left the reveal in the pool")
	}
	if err := pool.AddLocal(legacyTx); err != nil {
		t.Fatalf("pool rewind did not restore ECDSA admission: %v", err)
	}
}
