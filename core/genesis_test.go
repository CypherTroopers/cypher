package core

import (
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/state"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/params"
)

func TestSetupGenesisMainnetPQCompatibility(t *testing.T) {
	rawGenesis, err := os.ReadFile("../genesis.json")
	if err != nil {
		t.Fatal(err)
	}
	var genesis Genesis
	if err := json.Unmarshal(rawGenesis, &genesis); err != nil {
		t.Fatal(err)
	}
	const activation = 450000
	tests := []struct {
		name        string
		head        uint64
		old, next   *big.Int
		missingHead bool
		pruned      bool
		wantCompat  bool
	}{
		{name: "future schedule from legacy config", head: activation - 1, next: big.NewInt(activation)},
		{name: "future schedule with pruned states", head: activation - 1, next: big.NewInt(activation), pruned: true},
		{name: "future schedule can change", head: activation - 1, old: big.NewInt(activation), next: big.NewInt(activation + 1)},
		{name: "new schedule at head", head: activation, next: big.NewInt(activation), wantCompat: true},
		{name: "new schedule behind head", head: activation + 1, next: big.NewInt(activation), wantCompat: true},
		{name: "same active schedule", head: activation, old: big.NewInt(activation), next: big.NewInt(activation)},
		{name: "remove active schedule", head: activation + 1, old: big.NewInt(activation), wantCompat: true},
		{name: "postpone active schedule", head: activation, old: big.NewInt(activation), next: big.NewInt(activation + 1), wantCompat: true},
		{name: "missing head number", next: big.NewInt(activation), missingHead: true},
	}
	originalMainnet := params.MainnetChainConfig
	t.Cleanup(func() { params.MainnetChainConfig = originalMainnet })
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := rawdb.NewMemoryDatabase()
			defer db.Close()
			genesisBlock := genesis.ToBlock(nil)
			hash := genesisBlock.Hash()
			if hash != params.MainnetGenesisHash {
				t.Fatalf("genesis.json hash = %v, want mainnet %v", hash, params.MainnetGenesisHash)
			}
			if tt.pruned {
				rawdb.WriteBlock(db, genesisBlock)
				rawdb.WriteCanonicalHash(db, hash, 0)
			} else {
				genesis.MustCommit(db)
			}
			legacyConfig := *genesis.Config
			legacyConfig.PQBlock = tt.old
			rawdb.WriteChainConfig(db, hash, &legacyConfig)
			headHash := common.Hash{1}
			if !tt.missingHead {
				header := genesisBlock.Header()
				header.Number = new(big.Int).SetUint64(tt.head)
				rawdb.WriteHeader(db, header)
				headHash = header.Hash()
			}
			rawdb.WriteHeadHeaderHash(db, headHash)

			mainnet := *originalMainnet
			mainnet.PQBlock = tt.next
			mainnet.PQKeyRegistrationBlock = nil
			mainnet.PQConsensusBlock = nil
			mainnet.PQTxBlock = nil
			mainnet.PQDefaultBlock = nil
			mainnet.PQMigrationDelayBlocks = 0
			mainnet.PQRetireLegacyBlock = nil
			mainnet.PQStarkQCBlock = nil
			params.MainnetChainConfig = &mainnet
			selected, _, err := SetupGenesisBlock(db, nil)
			wantStored := tt.next
			switch {
			case tt.wantCompat:
				var compat *params.ConfigCompatError
				if !errors.As(err, &compat) || compat.What != "pqBlock" {
					t.Fatalf("SetupGenesisBlock error = %v, want pqBlock incompatibility", err)
				}
				wantStored = tt.old
			case tt.missingHead:
				if err == nil || !strings.Contains(err.Error(), "missing block number for head header hash") {
					t.Fatalf("SetupGenesisBlock error = %v, want missing head error", err)
				}
				wantStored = tt.old
			default:
				if err != nil {
					t.Fatal(err)
				}
				if !params.IsCypheriumMainnet(selected, hash) {
					t.Fatal("startup did not select the Chain ID 16166 mainnet config")
				}
			}
			stored := rawdb.ReadChainConfig(db, hash)
			if got := stored.PQBlock; !sameForkHeight(got, wantStored) {
				t.Errorf("stored pqBlock = %v, want %v", got, wantStored)
			}
			if got := rawdb.ReadHeadHeaderHash(db); got != headHash {
				t.Errorf("stored head changed to %v, want %v", got, headHash)
			}
			if got := rawdb.ReadBlock(db, hash, 0); got == nil || got.Hash() != hash {
				t.Fatal("historical genesis block cannot be read after startup")
			}
		})
	}
}

func TestSetupGenesisCustomPQFromGenesis(t *testing.T) {
	config := *params.AllEthashProtocolChanges
	config.ChainID = big.NewInt(16166)
	config.PQBlock = big.NewInt(0)
	genesis := &Genesis{Config: &config, Difficulty: big.NewInt(1)}
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	_, hash, err := SetupGenesisBlock(db, genesis)
	if err != nil {
		t.Fatal(err)
	}
	if hash == params.MainnetGenesisHash {
		t.Fatal("test must use a separate genesis hash")
	}
	selected, _, err := SetupGenesisBlock(db, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !selected.IsPQ(big.NewInt(0)) {
		t.Fatal("custom genesis PQ schedule was discarded on startup")
	}
	if got := rawdb.ReadBlock(db, hash, 0); got == nil || got.Hash() != hash {
		t.Fatal("custom genesis block cannot be read after startup")
	}
}

func TestSetupGenesisPQCompatibilityWithMissingState(t *testing.T) {
	config := *params.AllEthashProtocolChanges
	funded := common.Address{1}
	genesis := &Genesis{
		Config: &config, Difficulty: big.NewInt(1),
		Alloc: GenesisAlloc{funded: {Balance: big.NewInt(1)}},
	}
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	// Set up a database with headers and a config, but without the genesis trie.
	genesisBlock := genesis.ToBlock(nil)
	hash := genesisBlock.Hash()
	rawdb.WriteBlock(db, genesisBlock)
	rawdb.WriteCanonicalHash(db, hash, 0)
	rawdb.WriteChainConfig(db, hash, &config)
	header := &types.Header{ParentHash: hash, Number: big.NewInt(1), Difficulty: big.NewInt(1)}
	rawdb.WriteHeader(db, header)
	rawdb.WriteHeadHeaderHash(db, header.Hash())

	proposed := config
	proposed.PQBlock = big.NewInt(1)
	genesis.Config = &proposed
	_, _, err := SetupGenesisBlock(db, genesis)
	var compat *params.ConfigCompatError
	if !errors.As(err, &compat) || compat.What != "pqBlock" {
		t.Fatalf("SetupGenesisBlock error = %v, want pqBlock incompatibility", err)
	}
	if head := rawdb.ReadHeadHeaderHash(db); head != header.Hash() {
		t.Errorf("stored head changed to %v, want %v", head, header.Hash())
	}
	if got := rawdb.ReadChainConfig(db, hash); got.PQBlock != nil {
		t.Errorf("stored pqBlock = %v, want nil", got.PQBlock)
	}

	proposed.PQBlock = big.NewInt(2)
	if _, _, err := SetupGenesisBlock(db, genesis); err != nil {
		t.Fatal(err)
	}
	if _, err := state.New(genesisBlock.Root(), state.NewDatabase(db), nil); err != nil {
		t.Fatalf("genesis trie was not restored: %v", err)
	}
	if head := rawdb.ReadHeadHeaderHash(db); head != header.Hash() {
		t.Errorf("restoring genesis moved the stored head to %v, want %v", head, header.Hash())
	}
}

func sameForkHeight(a, b *big.Int) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Cmp(b) == 0
}
