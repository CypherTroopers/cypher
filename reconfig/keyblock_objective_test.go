package reconfig

import (
	"crypto/mldsa"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/consensus"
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
	"github.com/cypherium/cypher/trie"
)

type objectiveKeyService struct{ serviceI }

func (*objectiveKeyService) syncCommittee(*bftview.Committee, *types.KeyBlock) {}

type objectiveCandidateEngine struct {
	consensus.Engine
	calls int
	err   error
}

func (e *objectiveCandidateEngine) VerifyCandidate(types.KeyChainReader, *types.Candidate) error {
	e.calls++
	return e.err
}

type objectiveKeyFixture struct {
	keys      []*bls.SecretKey
	service   *keyService
	engine    *objectiveCandidateEngine
	view      *bftview.View
	candidate *types.Candidate
	block     *types.KeyBlock
}

func newObjectiveKeyFixture(t *testing.T, pqFinality, localLeader, markedOutgoing bool) *objectiveKeyFixture {
	t.Helper()
	if err := bls.Init(bls.CurveFp254BNb); err != nil {
		t.Fatal(err)
	}
	f := &objectiveKeyFixture{}
	config := *params.AllEthashProtocolChanges
	config.ChainID = big.NewInt(16166)
	config.PQBlock, config.PQKeyRegistrationBlock = big.NewInt(1), big.NewInt(2)
	config.PQConsensusBlock = big.NewInt(3)
	if !pqFinality {
		config.PQConsensusBlock = big.NewInt(100)
	}
	config.PQTxBlock, config.PQDefaultBlock, config.PQRetireLegacyBlock, config.PQStarkQCBlock = nil, nil, nil, nil
	config.GenCommittee = make(params.GenesisCommittee)
	for i := 0; i < 4; i++ {
		secret := new(bls.SecretKey)
		secret.SetByCSPRNG()
		f.keys = append(f.keys, secret)
		config.GenCommittee[i] = common.Cnode{Public: hex.EncodeToString(secret.GetPublicKey().Serialize()),
			Address: fmt.Sprintf("127.0.0.1:%d", 30303+i), CoinBase: common.Address{byte(i + 1)}.Hex()}
	}
	db := rawdb.NewMemoryDatabase()
	t.Cleanup(func() { db.Close() })
	bftview.SetCommitteeConfig(db, nil, nil)
	t.Cleanup(func() {
		bftview.SetServerInfo("", "")
		bftview.SetCommitteeConfig(nil, nil, nil)
	})
	genesis := &core.Genesis{Config: &config, Difficulty: big.NewInt(1), GasLimit: 10_000_000}
	if _, err := genesis.Commit(db); err != nil {
		t.Fatal(err)
	}
	if _, err := (&core.GenesisKey{Config: &config, Difficulty: big.NewInt(1)}).Commit(db); err != nil {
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
	if localLeader {
		bftview.SetServerInfo(config.GenCommittee[0].Address, config.GenCommittee[0].Public)
	} else {
		bftview.SetServerInfo("", "")
	}
	for i := 0; i < 2; i++ {
		parent := bc.CurrentBlock()
		header := &types.Header{Number: new(big.Int).Add(parent.Number(), common.Big1), ParentHash: parent.Hash(),
			KeyHash: kbc.CurrentBlock().Hash(), Difficulty: big.NewInt(1), GasLimit: parent.GasLimit(),
			Time: parent.Time() + 1, Coinbase: common.HexToAddress(config.GenCommittee[0].CoinBase)}
		state, err := bc.StateAt(parent.Root())
		if err != nil {
			t.Fatal(err)
		}
		receipts, _, gas, err := bc.Processor().Process(types.NewBlock(header, nil, nil, nil, new(trie.Trie)), state, *bc.GetVMConfig())
		if err != nil {
			t.Fatal(err)
		}
		header.GasUsed, header.Root = gas, state.IntermediateRoot(config.IsEIP158(header.Number))
		if _, err := bc.InsertBlock(types.NewBlock(header, nil, nil, receipts, new(trie.Trie))); err != nil {
			t.Fatal(err)
		}
	}
	f.engine = &objectiveCandidateEngine{Engine: engine}
	f.service = &keyService{s: &objectiveKeyService{}, bc: bc, kbc: kbc, config: &config, engine: f.engine}
	parent, keyParent := bc.CurrentBlock(), kbc.CurrentBlock()
	f.view = &bftview.View{TxNumber: parent.NumberU64(), TxHash: parent.Hash(), KeyNumber: keyParent.NumberU64(),
		KeyHash: keyParent.Hash(), CommitteeHash: keyParent.CommitteeHash(), LeaderIndex: 0}
	incoming := new(bls.SecretKey)
	incoming.SetByCSPRNG()
	quantum, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	coinbase := common.Address{0x70}
	proof, err := bftview.CreatePQKeyProof(bc.PQKeyDomain(), coinbase, incoming, quantum)
	if err != nil {
		t.Fatal(err)
	}
	f.candidate = types.NewCandidate(keyParent.Hash(), big.NewInt(1), keyParent.NumberU64()+1, parent.NumberU64(), nil,
		net.IPv4(127, 0, 0, 9).To4(), proof, coinbase.Hex(), 30309)
	f.candidate.KeyCandidate.Nonce = types.EncodeNonce(10)
	memberKey, err := bftview.CandidateMemberKey(proof)
	if err != nil {
		t.Fatal(err)
	}
	committee := bftview.GetCurrentMember().Copy()
	outgoing := committee.Add(&common.Cnode{Address: "127.0.0.9:30309", Public: memberKey, CoinBase: coinbase.Hex()}, 0, "")
	if outgoing == nil {
		t.Fatal("fixture did not create a committee transition")
	}
	header := types.CopyKeyBlockHeader(f.candidate.KeyCandidate)
	header.CommitteeHash = committee.RlpHash()
	outAddress := outgoing.CoinBase
	if markedOutgoing {
		outAddress = "*" + outAddress
	}
	f.block = types.NewKeyBlock(header).WithBody(proof, coinbase.Hex(), outgoing.Public, outAddress,
		committee.Leader().Public, committee.Leader().CoinBase)
	return f
}

func TestPQKeyBlockValidationRetainsPreparedCandidate(t *testing.T) {
	for _, pqFinality := range []bool{false, true} {
		t.Run(fmt.Sprintf("P1=%v", pqFinality), func(t *testing.T) {
			f := newObjectiveKeyFixture(t, pqFinality, false, false)
			if err := f.service.verifyKeyBlock(f.block, f.candidate, f.view); err != nil {
				t.Fatalf("initial objective proposal: %v", err)
			}
			better := types.DecodeToCandidate(f.candidate.EncodeToBytes())
			better.KeyCandidate.Nonce = types.EncodeNonce(1)
			f.service.bestCandidate = better
			if f.service.getBestCandidate(false) != better {
				t.Fatal("better local candidate was not retained for proposal selection")
			}
			replayed := types.DecodeToCandidate(f.candidate.EncodeToBytes())
			err := f.service.verifyKeyBlock(f.block, replayed, f.view)
			if pqFinality {
				if err != nil || f.engine.calls != 2 {
					t.Fatalf("prepared candidate changed validity after local preference changed: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "not the best") {
				t.Fatalf("historical candidate preference changed: %v", err)
			}
		})
	}
}

func TestPQKeyBlockLocalLeaderMustVerifyCandidate(t *testing.T) {
	for _, pqFinality := range []bool{false, true} {
		t.Run(fmt.Sprintf("P1=%v", pqFinality), func(t *testing.T) {
			f := newObjectiveKeyFixture(t, pqFinality, true, false)
			rejected := errors.New("invalid candidate PoW")
			f.engine.err = rejected
			err := f.service.verifyKeyBlock(f.block, f.candidate, f.view)
			if pqFinality {
				if !errors.Is(err, rejected) || f.engine.calls != 1 {
					t.Fatalf("local leader skipped objective candidate validation: %v", err)
				}
			} else if err != nil || f.engine.calls != 0 {
				t.Fatalf("historical leader path changed: %v", err)
			}
		})
	}
}

func TestPQKeyBlockValidationIndependentOfCertificateSignerSelection(t *testing.T) {
	for _, pqFinality := range []bool{false, true} {
		t.Run(fmt.Sprintf("P1=%v", pqFinality), func(t *testing.T) {
			f := newObjectiveKeyFixture(t, pqFinality, false, true)
			for _, mask := range []byte{0x0e, 0x07} {
				for height := uint64(1); height <= f.service.bc.CurrentBlockN(); height++ {
					block := f.service.bc.GetBlockByNumber(height)
					before := block.Header().Hash()
					var aggregate *bls.Sign
					for i, key := range f.keys {
						if mask&(1<<uint(i)) != 0 {
							signature := key.SignHash(crypto.Keccak256(block.CopyOrg().EncodeToBytes()))
							if aggregate == nil {
								aggregate = signature
							} else {
								aggregate.Add(signature)
							}
						}
					}
					block.SetSignature(aggregate.Serialize(), []byte{mask})
					if before != block.Header().Hash() {
						t.Fatal("signer set unexpectedly changed canonical block identity")
					}
				}
				err := f.service.verifyKeyBlock(f.block, f.candidate, f.view)
				if pqFinality || mask == 0x07 {
					if err != nil {
						t.Fatalf("objective committee transition rejected for signer mask %x: %v", mask, err)
					}
				} else if err == nil || !strings.Contains(err.Error(), "badAddress") {
					t.Fatalf("historical failure-score policy changed: %v", err)
				}
			}
		})
	}
}
