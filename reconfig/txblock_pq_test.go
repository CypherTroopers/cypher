package reconfig

import (
	"crypto/ecdsa"
	"crypto/mldsa"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/consensus/ethash"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/crypto/bls"
	"github.com/cypherium/cypher/event"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
	"github.com/cypherium/cypher/trie"
)

type proposalTestBackend struct{ core.Backend }

func (proposalTestBackend) CandidatePool() *core.CandidatePool { return nil }

type proposalValidationFixture struct {
	service   *Service
	key       *ecdsa.PrivateKey
	sender    common.Address
	recipient common.Address
	view      *bftview.View
	classical []*bls.SecretKey
	quantum   []*mldsa.PrivateKey
}

func newProposalValidationFixture(t *testing.T) *proposalValidationFixture {
	return newProposalValidationFixtureAt(t, 2)
}

func newProposalValidationFixtureAt(t *testing.T, parentHeight uint64) *proposalValidationFixture {
	t.Helper()
	if err := bls.Init(bls.CurveFp254BNb); err != nil {
		t.Fatal(err)
	}
	var classical []*bls.SecretKey
	var quantum []*mldsa.PrivateKey
	config := *params.AllEthashProtocolChanges
	config.ChainID = big.NewInt(16166)
	config.PQBlock, config.PQKeyRegistrationBlock, config.PQConsensusBlock = big.NewInt(0), big.NewInt(0), big.NewInt(3)
	config.PQTxBlock, config.PQDefaultBlock, config.PQRetireLegacyBlock, config.PQStarkQCBlock = nil, nil, nil, nil
	config.GenCommittee = make(params.GenesisCommittee)
	for i := 0; i < 2; i++ {
		secret := new(bls.SecretKey)
		secret.SetByCSPRNG()
		pq, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		classical, quantum = append(classical, secret), append(quantum, pq)
		encoded := append(secret.GetPublicKey().Serialize(), pq.PublicKey().Bytes()...)
		config.GenCommittee[i] = common.Cnode{Public: "pq1:" + hex.EncodeToString(encoded),
			Address: fmt.Sprintf("127.0.0.1:%d", 30303+i), CoinBase: common.Address{byte(0x20 + i)}.Hex()}
	}
	public := hex.EncodeToString(classical[0].GetPublicKey().Serialize())
	db := rawdb.NewMemoryDatabase()
	t.Cleanup(func() { db.Close() })
	bftview.SetCommitteeConfig(db, nil, nil)
	t.Cleanup(func() {
		bftview.SetServerInfo("", "")
		bftview.SetCommitteeConfig(nil, nil, nil)
	})
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sender := crypto.PubkeyToAddress(key.PublicKey)
	genesis := &core.Genesis{Config: &config, Difficulty: big.NewInt(1), GasLimit: 10_000_000,
		Alloc: core.GenesisAlloc{sender: {Balance: big.NewInt(1_000_000_000)}}}
	if _, err := genesis.Commit(db); err != nil {
		t.Fatal(err)
	}
	keyGenesis := &core.GenesisKey{Config: &config, Difficulty: big.NewInt(1)}
	if _, err := keyGenesis.Commit(db); err != nil {
		t.Fatal(err)
	}
	engine := ethash.NewFaker()
	t.Cleanup(func() { engine.Close() })
	kbc, err := core.NewKeyBlockChain(proposalTestBackend{}, db, nil, &config, engine, new(event.TypeMux))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(kbc.Stop)
	cache := &core.CacheConfig{TrieCleanLimit: 16, TrieDirtyLimit: 16, TrieTimeLimit: time.Minute}
	bc, err := core.NewBlockChain(db, cache, &config, engine, vm.Config{}, nil, nil, kbc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bc.Stop)
	bftview.SetCommitteeConfig(db, kbc, nil)
	bftview.SetServerInfo("127.0.0.1:30303", public)
	service := &Service{bc: bc, kbc: kbc}
	service.txService = &txService{s: service, bc: bc, kbc: kbc, config: &config}
	atomic.StoreInt32(&service.runningState, 1)
	// Keep the pacemaker stopped while invoking the real application callback.
	atomic.StoreInt32(&service.startingState, 1)
	f := &proposalValidationFixture{service: service, key: key, sender: sender, recipient: common.Address{0x30}, classical: classical, quantum: quantum}
	for i := uint64(0); i < parentHeight; i++ {
		block := f.proposal(t, nil)
		if config.IsPQConsensus(block.Number()) {
			f.signFinality(t, block)
		}
		if _, err := bc.InsertBlock(block); err != nil {
			t.Fatal(err)
		}
	}
	parent, keyBlock := bc.CurrentBlock(), kbc.CurrentBlock()
	f.view = &bftview.View{TxNumber: parent.NumberU64(), TxHash: parent.Hash(), KeyNumber: keyBlock.NumberU64(),
		KeyHash: keyBlock.Hash(), CommitteeHash: keyBlock.CommitteeHash(), LeaderIndex: 0}
	service.currentView = *f.view
	if !bftview.IamLeader(service.GetCurrentView().LeaderIndex) {
		t.Fatal("fixture must exercise the former local-leader validation bypass")
	}
	return f
}

func (f *proposalValidationFixture) signFinality(t *testing.T, block *types.Block) {
	t.Helper()
	state := types.FinalityVoteState(1, block.CopyOrg().EncodeToBytes())
	classical := f.classical[0].SignHash(crypto.Keccak256(state))
	classical.Add(f.classical[1].SignHash(crypto.Keccak256(state)))
	domain := hotstuff.NewPQVoteDomain(f.service.bc.Genesis().Hash(), f.service.bc.Config().ChainID, block.KeyHash())
	digest := domain.Digest(block.NumberU64(), state)
	pq := binary.BigEndian.AppendUint16([]byte{2}, uint16(len(f.quantum)))
	for _, key := range f.quantum {
		signature, err := key.SignDeterministic(digest[:], &mldsa.Options{Context: hotstuff.PQVoteTContext})
		if err != nil {
			t.Fatal(err)
		}
		pq = append(pq, signature...)
	}
	dual, err := hotstuff.EncodeDualQC(classical.Serialize(), pq)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := types.EncodeFinalityQC(1, dual)
	if err != nil {
		t.Fatal(err)
	}
	block.SetSignature(certificate, []byte{3})
}

func (f *proposalValidationFixture) transaction(t *testing.T, nonce uint64, amount *big.Int) *types.Transaction {
	t.Helper()
	tx, err := types.SignTx(types.NewTransaction(nonce, f.recipient, amount, 21_000, big.NewInt(1), nil),
		types.NewEIP155Signer(f.service.bc.Config().ChainID), f.key)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func (f *proposalValidationFixture) proposal(t *testing.T, txs types.Transactions) *types.Block {
	return f.proposalWithUncles(t, txs, nil)
}

func (f *proposalValidationFixture) proposalWithUncles(t *testing.T, txs types.Transactions, uncles []*types.Header) *types.Block {
	t.Helper()
	bc := f.service.bc
	parent := bc.CurrentBlock()
	header := &types.Header{Number: new(big.Int).Add(parent.Number(), common.Big1), ParentHash: parent.Hash(),
		KeyHash: f.service.kbc.CurrentBlock().Hash(), Difficulty: big.NewInt(1), GasLimit: parent.GasLimit(),
		Time: parent.Time() + 1, Coinbase: common.Address{0x20}}
	statedb, err := bc.StateAt(parent.Root())
	if err != nil {
		t.Fatal(err)
	}
	temporary := types.NewBlock(header, txs, uncles, nil, new(trie.Trie))
	receipts, _, gas, err := bc.Processor().Process(temporary, statedb, *bc.GetVMConfig())
	if err != nil {
		t.Fatal(err)
	}
	header.GasUsed, header.Root = gas, statedb.IntermediateRoot(bc.Config().IsEIP158(header.Number))
	return types.NewBlock(header, txs, uncles, receipts, new(trie.Trie))
}

func TestPQProposalExecutionRejectsInvalidStateBeforeVoting(t *testing.T) {
	f := newProposalValidationFixture(t)
	valid := f.proposal(t, types.Transactions{f.transaction(t, 0, big.NewInt(9))})
	for _, tc := range []struct {
		name string
		edit func(*types.Header)
		want string
	}{
		{"state root", func(h *types.Header) { h.Root[0] ^= 1 }, "invalid merkle root"},
		{"receipt root", func(h *types.Header) { h.ReceiptHash[0] ^= 1 }, "invalid receipt root"},
		{"gas used", func(h *types.Header) { h.GasUsed++ }, "invalid gas used"},
		{"bloom", func(h *types.Header) { h.Bloom[0] ^= 1 }, "invalid bloom"},
		{"transaction root", func(h *types.Header) { h.TxHash[0] ^= 1 }, "transaction root hash mismatch"},
		{"timestamp", func(h *types.Header) { h.Time = f.service.bc.CurrentBlock().Time() }, "invalid header"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			header := valid.Header()
			tc.edit(header)
			invalid := valid.WithSeal(header)
			if err := f.service.OnPropose(invalid.EncodeToBytes(), nil, f.view.EncodeToBytes()); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("local leader voted for invalid %s: %v", tc.name, err)
			}
		})
	}
	for _, tc := range []struct {
		name string
		tx   *types.Transaction
	}{
		{"wrong nonce", f.transaction(t, 1, big.NewInt(9))},
		{"insufficient balance", f.transaction(t, 0, big.NewInt(2_000_000_000))},
		{"missing signature", types.NewTransaction(0, f.recipient, big.NewInt(9), 21_000, big.NewInt(1), nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			header := valid.Header()
			txs := types.Transactions{tc.tx}
			header.TxHash = types.DeriveSha(txs, new(trie.Trie))
			invalid := types.NewBlockWithHeader(header).WithBody(txs, nil)
			if err := f.service.OnPropose(invalid.EncodeToBytes(), nil, f.view.EncodeToBytes()); err == nil || !strings.Contains(err.Error(), "invalid proposal execution") {
				t.Fatalf("local leader voted for invalid transaction: %v", err)
			}
		})
	}
	if err := f.service.OnPropose(valid.EncodeToBytes(), nil, f.view.EncodeToBytes()); err != nil {
		t.Fatalf("valid unsigned self-leader proposal rejected: %v", err)
	}
	if err := f.service.OnPropose(valid.EncodeToBytes(), nil, f.view.EncodeToBytes()); err != nil {
		t.Fatalf("revalidation consumed speculative state: %v", err)
	}
	state, err := f.service.bc.State()
	if err != nil {
		t.Fatal(err)
	}
	if f.service.bc.CurrentBlockN() != 2 || f.service.bc.CurrentBlock().Hash() != f.view.TxHash ||
		state.GetNonce(f.sender) != 0 || state.GetBalance(f.sender).Cmp(big.NewInt(1_000_000_000)) != 0 ||
		state.GetBalance(f.recipient).Sign() != 0 || f.service.bc.HasBlock(valid.Hash(), valid.NumberU64()) {
		t.Fatal("proposal validation committed speculative transactions or changed the canonical head")
	}
}

func TestPQProposalMustExtendCanonicalParentWithoutFinalCertificate(t *testing.T) {
	f := newProposalValidationFixture(t)
	valid := f.proposal(t, nil)
	for _, tc := range []struct {
		name string
		edit func(*types.Header)
	}{
		{"different parent", func(h *types.Header) { h.ParentHash[0] ^= 1 }},
		{"future height", func(h *types.Header) { h.Number.Add(h.Number, common.Big1) }},
		{"old height", func(h *types.Header) { h.Number.Sub(h.Number, common.Big1) }},
		{"foreign key block", func(h *types.Header) { h.KeyHash[0] ^= 1 }},
		{"preexisting signature", func(h *types.Header) { h.SignInfo.Signature = []byte{1} }},
		{"preexisting signer mask", func(h *types.Header) { h.SignInfo.Exceptions = []byte{7} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			header := valid.Header()
			tc.edit(header)
			if err := f.service.txService.verifyTxBlock(valid.WithSeal(header)); err == nil {
				t.Fatalf("accepted proposal with %s", tc.name)
			}
		})
	}
	if err := f.service.txService.verifyTxBlock(valid); err != nil {
		t.Fatalf("valid empty proposal rejected: %v", err)
	}
}

func TestPQEmptyUnclePolicyAcrossVotingAndImport(t *testing.T) {
	for _, height := range []uint64{2, 3, 4} {
		for _, variant := range []string{"uncle body", "hidden uncle body", "false uncle commitment", "canonical empty"} {
			t.Run(fmt.Sprintf("height=%d/%s", height, variant), func(t *testing.T) {
				f := newProposalValidationFixtureAt(t, height-1)
				attacker := common.Address{0x99}
				var uncles []*types.Header
				if variant == "uncle body" || variant == "hidden uncle body" {
					// A same-height uncle with no ancestry or PoW is fabricated.
					// The inherited reward routine nevertheless pays a full reward.
					uncles = []*types.Header{{Number: new(big.Int).SetUint64(height), Coinbase: attacker}}
				}
				block := f.proposalWithUncles(t, nil, uncles)
				header := block.Header()
				if variant == "hidden uncle body" {
					header.UncleHash = types.EmptyUncleHash
				} else if variant == "false uncle commitment" {
					header.UncleHash = common.Hash{0x99}
				}
				block = block.WithSeal(header)
				active := height >= 3
				reject := active && variant != "canonical empty"
				bodyErr := f.service.bc.Validator().ValidateBody(block)
				voteErr := f.service.OnPropose(block.EncodeToBytes(), nil, f.view.EncodeToBytes())
				if reject {
					if !errors.Is(bodyErr, core.ErrUnexpectedUncles) || !errors.Is(voteErr, core.ErrUnexpectedUncles) {
						t.Fatalf("P1+ uncle policy differed between import validation and voting: body=%v, vote=%v", bodyErr, voteErr)
					}
				} else if bodyErr != nil || voteErr != nil {
					t.Fatalf("valid or historical proposal rejected: body=%v, vote=%v", bodyErr, voteErr)
				}
				if active {
					f.signFinality(t, block)
					if err := f.service.bc.Validator().VerifySignature(block); err != nil {
						t.Fatalf("fixture must carry a valid dual finality QC: %v", err)
					}
				}
				_, importErr := f.service.bc.InsertBlock(block)
				if reject {
					if !errors.Is(importErr, core.ErrUnexpectedUncles) {
						t.Fatalf("local import accepted an invalid body with a valid QC: %v", importErr)
					}
					if _, err := f.service.bc.InsertChain(types.Blocks{block}); !errors.Is(err, core.ErrUnexpectedUncles) {
						t.Fatalf("full-sync import accepted an invalid body with a valid QC: %v", err)
					}
					if f.service.bc.CurrentBlockN() != height-1 {
						t.Fatal("rejected uncle body advanced the canonical head")
					}
				} else if importErr != nil || f.service.bc.CurrentBlockN() != height {
					t.Fatalf("valid or historical block import failed: %v", importErr)
				}
				statedb, err := f.service.bc.State()
				if err != nil {
					t.Fatal(err)
				}
				expected := new(big.Int)
				if !active && len(uncles) != 0 {
					expected.Set(ethash.FrontierBlockReward)
				}
				if statedb.GetBalance(attacker).Cmp(expected) != 0 {
					t.Fatalf("uncle reward changed across the wrong side of P1: have %s, want %s", statedb.GetBalance(attacker), expected)
				}
			})
		}
	}
}
