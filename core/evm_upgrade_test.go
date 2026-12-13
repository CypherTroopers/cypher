package core

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/consensus/ethash"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/state"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/rlp"
	"github.com/cypherium/cypher/trie"

	ethcommon "github.com/ethereum/go-ethereum/common"
	ethcore "github.com/ethereum/go-ethereum/core"
	eth "github.com/ethereum/go-ethereum/core/types"
	ethvm "github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto/kzg4844"
	ethparams "github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

func TestMainnetEVMUpgradeConfig(t *testing.T) {
	data, err := os.ReadFile("../genesis.json")
	if err != nil {
		t.Fatal(err)
	}
	var g Genesis
	if err := json.Unmarshal(data, &g); err != nil {
		t.Fatal(err)
	}
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	cfg, hash, err := SetupGenesisBlock(db, &g)
	if err != nil || hash != params.MainnetGenesisHash || !params.IsCypheriumMainnet(cfg, hash) {
		t.Fatalf("init: %v, %v", hash, err)
	}
	check := func(c *params.ChainConfig) {
		t.Helper()
		if c == nil || c.Ethash == nil || c.IsIstanbul(big.NewInt(182529)) || !c.IsIstanbul(big.NewInt(182530)) ||
			c.IsEIP2565(big.NewInt(399999)) || !c.IsEIP2565(big.NewInt(400000)) || c.IsYoloV1(big.NewInt(400000)) {
			t.Fatalf("unexpected schedule %v", c)
		}
		for i, n := range []*big.Int{c.EIP2565Block, c.BerlinBlock, c.LondonBlock, c.ShanghaiBlock, c.CancunBlock, c.PragueBlock, c.OsakaBlock} {
			if n == nil || n.Int64() != 400000+int64(i)*100 {
				t.Fatalf("wrong fork %d: %v", i, n)
			}
		}
		if c.IsFixedTransfer(big.NewInt(399999)) || !c.IsFixedTransfer(big.NewInt(400000)) || c.BlobBlock != nil || c.AmsterdamBlock != nil || c.BPO1Block != nil || c.BPO2Block != nil {
			t.Fatal("unexpected future fork")
		}
	}
	check(cfg)
	check(rawdb.ReadChainConfig(db, hash))
	// Simulate a database from a node built before the upgrade.
	old := *params.MainnetChainConfig
	old.EIP2565Block, old.FixedTransferBlock = nil, nil
	old.BerlinBlock, old.LondonBlock, old.ShanghaiBlock = nil, nil, nil
	old.CancunBlock, old.PragueBlock, old.OsakaBlock = nil, nil, nil
	setHead := func(height uint64) {
		head := common.BigToHash(new(big.Int).SetUint64(height))
		rawdb.WriteHeaderNumber(db, head, height)
		rawdb.WriteHeadHeaderHash(db, head)
	}
	setHead(399999)
	rawdb.WriteChainConfig(db, hash, &old)
	for _, gen := range []*Genesis{nil, &g, nil} {
		c, h, e := SetupGenesisBlock(db, gen)
		if e != nil || h != hash {
			t.Fatalf("restart: %v %v", h, e)
		}
		check(c)
		check(rawdb.ReadChainConfig(db, hash))
	}
	setHead(400000)
	if c, _, e := SetupGenesisBlock(db, nil); e != nil {
		t.Fatal(e)
	} else {
		check(c)
	}
	rawdb.WriteChainConfig(db, hash, &old)
	_, _, err = SetupGenesisBlock(db, nil)
	var incompatible *params.ConfigCompatError
	if !errors.As(err, &incompatible) || incompatible.RewindTo != 399999 || rawdb.ReadChainConfig(db, hash).EIP2565Block != nil {
		t.Fatalf("late schedule change must leave database unchanged, got %v", err)
	}
	// The previous 20,000-block schedule shares the first two changes at
	// 400000. Its first different execution rule is Berlin at 400100.
	previous := *cfg
	previous.BerlinBlock, previous.LondonBlock = big.NewInt(420000), big.NewInt(440000)
	previous.ShanghaiBlock, previous.CancunBlock = big.NewInt(460000), big.NewInt(480000)
	previous.PragueBlock, previous.OsakaBlock = big.NewInt(500000), big.NewInt(520000)
	setHead(400099)
	rawdb.WriteChainConfig(db, hash, &previous)
	if _, _, err := SetupGenesisBlock(db, nil); err != nil {
		t.Fatal(err)
	}
	check(rawdb.ReadChainConfig(db, hash))
	setHead(400100)
	rawdb.WriteChainConfig(db, hash, &previous)
	_, _, err = SetupGenesisBlock(db, nil)
	if !errors.As(err, &incompatible) || incompatible.RewindTo != 400099 || rawdb.ReadChainConfig(db, hash).BerlinBlock.Cmp(previous.BerlinBlock) != 0 {
		t.Fatalf("incompatible Berlin schedule must leave database unchanged, got %v", err)
	}
	// Chain ID alone and genesis hash alone are both insufficient.
	other := *g.Config
	other.ChainID = big.NewInt(16167)
	rawdb.WriteChainConfig(db, hash, &other)
	if c, _, e := SetupGenesisBlock(db, nil); e != nil || c.ChainID.Cmp(other.ChainID) != 0 || c.EIP2565Block != nil {
		t.Fatalf("other chain: %v %v", c, e)
	}
	g.Timestamp++
	otherDB := rawdb.NewMemoryDatabase()
	defer otherDB.Close()
	if c, h, e := SetupGenesisBlock(otherDB, &g); e != nil || h == hash || c.EIP2565Block != nil {
		t.Fatalf("other genesis: %v %v", c, e)
	}
}

func TestMainnetEVMUpgradeBlockExecution(t *testing.T) {
	cfg := params.MainnetChainConfig
	engine := ethash.NewNormal()
	defer engine.Close()
	bc := &BlockChain{chainConfig: cfg, engine: engine}
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	from := crypto.PubkeyToAddress(key.PublicKey)
	beneficiary := common.HexToAddress("0x5678")
	signer := types.NewEIP155Signer(cfg.ChainID)
	proposal, validation := executionState(t), executionState(t)
	proposal.AddBalance(from, big.NewInt(params.Ether))
	validation.AddBalance(from, big.NewInt(params.Ether))
	parent := executionHeader(399998)
	// Carry the state and parent header across all six 100-block intervals.
	for height := int64(399999); height <= 400601; height++ {
		// Transfer to a new EOA, send again with excess gas, then call MODEXP.
		to := common.BigToAddress(big.NewInt(height))
		nonce := proposal.GetNonce(from)
		txs := types.Transactions{
			types.NewTransaction(nonce, to, big.NewInt(1), 21000, big.NewInt(1e9), nil),
			types.NewTransaction(nonce+1, to, big.NewInt(2), 50000, big.NewInt(1e9), nil),
			types.NewTransaction(nonce+2, common.HexToAddress("0x05"), new(big.Int), 50000, big.NewInt(1e9), nil),
		}
		for i, tx := range txs {
			txs[i], err = types.SignTx(tx, signer, key)
			if err != nil {
				t.Fatal(err)
			}
		}
		wantBeneficiary := new(big.Int).Set(proposal.GetBalance(beneficiary))
		h := &types.Header{Number: big.NewInt(height), Difficulty: big.NewInt(1100), GasLimit: 700000000, Coinbase: beneficiary, Time: parent.Time + 1}
		h.ParentHash = parent.Hash()
		h.SetExecutionFees(cfg, parent)
		if err := h.VerifyExecutionFees(cfg, parent); err != nil {
			t.Fatalf("height %d: %v", height, err)
		}
		gp := new(GasPool).AddGas(h.GasLimit)
		PrepareExecutionState(cfg, h, proposal)
		if height >= 400500 {
			slot := common.BigToHash(big.NewInt((height - 1) % 8191))
			if proposal.GetState(common.Address(ethparams.HistoryStorageAddress), slot) != h.ParentHash {
				t.Fatalf("missing parent hash at %d", height)
			}
		}
		var receipts types.Receipts
		fees := new(big.Int)
		for i, tx := range txs {
			proposal.Prepare(tx.Hash(), common.Hash{}, i)
			before := new(big.Int).Set(proposal.GetBalance(from))
			r, err := ApplyTransaction(cfg, bc, nil, gp, proposal, h, tx, &h.GasUsed, vm.Config{})
			if err != nil {
				t.Fatalf("height %d tx %d: %v", height, i, err)
			}
			want := uint64(21000)
			if i == 2 && height >= 400000 {
				want += 200
				if height >= 400600 {
					want += 300
				}
			}
			if r.Status != types.ReceiptStatusSuccessful || r.GasUsed != want {
				t.Fatalf("height %d tx %d: status %d gas %d, want success with %d", height, i, r.Status, r.GasUsed, want)
			}
			fee := new(big.Int).Mul(tx.GasPrice(), new(big.Int).SetUint64(want))
			paid := new(big.Int).Sub(before, proposal.GetBalance(from))
			if paid.Sub(paid, tx.Value()).Cmp(fee) != 0 {
				t.Fatalf("height %d tx %d: paid %v, want %v", height, i, paid, fee)
			}
			fees.Add(fees, fee)
			receipts = append(receipts, r)
		}
		tips := new(big.Int).Set(fees)
		if h.BaseFee != nil {
			tips.Sub(tips, new(big.Int).Mul(h.BaseFee, new(big.Int).SetUint64(h.GasUsed)))
		}
		wantBeneficiary.Add(wantBeneficiary, tips)
		if proposal.GetBalance(beneficiary).Cmp(wantBeneficiary) != 0 || proposal.GetBalance(to).Cmp(big.NewInt(3)) != 0 || gp.Gas() != h.GasLimit-h.GasUsed {
			t.Fatalf("balance or gas pool mismatch at %d", height)
		}
		ethash.AccumulateRewards(cfg, proposal, h, nil)
		h.Root = proposal.IntermediateRoot(false)
		block := types.NewBlock(h, txs, nil, receipts, new(trie.Trie))
		var decoded types.Block
		if err := rlp.DecodeBytes(block.EncodeToBytes(), &decoded); err != nil || decoded.Hash() != block.Hash() {
			t.Fatalf("block RLP at %d: %v", height, err)
		}
		block = &decoded
		// Replay on the independent importer's state and check both roots.
		replayed, _, gas, err := NewStateProcessor(cfg, bc, engine).Process(block, validation, vm.Config{})
		if err != nil {
			t.Fatal(err)
		}
		if err := NewBlockValidator(cfg, bc, engine).ValidateState(block, validation, replayed, gas); err != nil {
			t.Fatalf("height %d: %v", height, err)
		}
		parent = block.Header()
	}
}

func executionHeader(height int64) *types.Header {
	h := &types.Header{Number: big.NewInt(height), Difficulty: big.NewInt(1100), Time: 1777777777000, GasLimit: 700000000, Coinbase: common.HexToAddress("0xdead")}
	if height >= 400200 {
		h.BaseFee = big.NewInt(100)
	}
	return h
}

func executionState(t *testing.T) *state.StateDB {
	t.Helper()
	db := rawdb.NewMemoryDatabase()
	t.Cleanup(func() { db.Close() })
	st, err := state.New(common.Hash{}, state.NewDatabase(db), nil)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestExecutionOpcodeBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name  string
		start int64
		code  string
		want  int64
	}{
		{"BASEFEE", 400200, "48", 100},
		{"PUSH0", 400300, "5f", 0},
		{"TSTORE TLOAD", 400400, "602a5f5d5f5c", 42},
		{"MCOPY", 400400, "602a5f5360015f601f5e601f51" + "60f81c", 42},
		{"BLOBHASH", 400400, "5f49", 0},
		{"BLOBBASEFEE", 400400, "4a", 0},
		{"CLZ", 400600, "60011e", 255},
		{"DIFFICULTY", 0, "44", 1100},
		{"CHAINID", 0, "46", 16166},
	} {
		t.Run(tc.name, func(t *testing.T) {
			heights := []int64{tc.start - 1, tc.start, tc.start + 1}
			if tc.start == 0 {
				heights = []int64{399999, 400100, 400200, 400300, 400400, 400500, 400600, 9999999}
			}
			for _, height := range heights {
				st := executionState(t)
				h := executionHeader(height)
				addr := common.HexToAddress("0x8001")
				st.SetCode(addr, common.FromHex(tc.code+"60005260206000f3"))
				st.Finalise(true)
				msg := types.NewMessage(common.Address{}, &addr, 0, new(big.Int), 100000, new(big.Int), nil, false)
				ctx := NewEVMContext(msg, h, nil, &h.Coinbase)
				m := vm.NewEVM(ctx, st, params.MainnetChainConfig, vm.Config{})
				r, err := ApplyMessage(m, msg, new(GasPool).AddGas(h.GasLimit))
				if err != nil {
					t.Fatal(height, err)
				}
				if height < tc.start {
					if !r.Failed() {
						t.Fatalf("available too early at %d", height)
					}
				} else if r.Failed() || len(r.ReturnData) != 32 || new(big.Int).SetBytes(r.ReturnData).Cmp(big.NewInt(tc.want)) != 0 {
					t.Fatalf("height %d: %x %v", height, r.ReturnData, r.Err)
				}
			}
		})
	}
}

func TestTypedExecution(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg := params.MainnetChainConfig
	from := crypto.PubkeyToAddress(key.PublicKey)
	to := ethcommon.HexToAddress("0x1234")
	id := uint256.MustFromBig(cfg.ChainID)
	authKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	auth, err := eth.SignSetCode(authKey, eth.SetCodeAuthorization{ChainID: *id, Address: to})
	if err != nil {
		t.Fatal(err)
	}
	authority := crypto.PubkeyToAddress(authKey.PublicKey)
	var blob kzg4844.Blob
	commit, err := kzg4844.BlobToCommitment(&blob)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := kzg4844.ComputeBlobProof(&blob, commit)
	if err != nil {
		t.Fatal(err)
	}
	side := eth.NewBlobTxSidecar(0, []kzg4844.Blob{blob}, []kzg4844.Commitment{commit}, []kzg4844.Proof{proof})
	blobTx := &eth.BlobTx{ChainID: id, Gas: 21000, GasTipCap: uint256.NewInt(2), GasFeeCap: uint256.NewInt(200), To: to, BlobFeeCap: uint256.NewInt(5), BlobHashes: side.BlobHashes(), Sidecar: side}
	for _, tc := range []struct {
		height int64
		tx     eth.TxData
		gas    uint64
	}{
		{400100, &eth.AccessListTx{ChainID: cfg.ChainID, GasPrice: big.NewInt(200), Gas: 30000, To: &to, AccessList: eth.AccessList{{Address: to, StorageKeys: []ethcommon.Hash{{1}}}}}, 25300},
		{400200, &eth.DynamicFeeTx{ChainID: cfg.ChainID, GasTipCap: big.NewInt(2), GasFeeCap: big.NewInt(200), Gas: 50000, To: &to}, 21000},
		{400400, blobTx, 21000},
		{400500, &eth.SetCodeTx{ChainID: id, GasTipCap: uint256.NewInt(2), GasFeeCap: uint256.NewInt(200), Gas: 60000, To: to, AuthList: []eth.SetCodeAuthorization{auth}}, 46000},
		{400600, blobTx, 21000},
	} {
		if tc.height == 400600 {
			if err := side.ToV1(); err != nil {
				t.Fatal(err)
			}
		}
		signed, err := eth.SignTx(eth.NewTx(tc.tx), eth.LatestSignerForChainID(cfg.ChainID), key)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := signed.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		tx := new(types.Transaction)
		if err = tx.UnmarshalBinary(raw); err != nil {
			t.Fatal(err)
		}
		signer := types.NewEIP155Signer(cfg.ChainID)
		if a, err := types.Sender(signer, tx); err != nil || a != from {
			t.Fatal(a, err)
		}
		if _, err := types.Sender(types.NewEIP155Signer(big.NewInt(1)), tx); err == nil {
			t.Fatal("wrong chain accepted")
		}
		if err := validateEnvelope(cfg, big.NewInt(tc.height-1), tx); err == nil {
			t.Fatalf("early type %d", tx.Type())
		}
		h := executionHeader(tc.height)
		// Keep the upstream typed-transaction fixtures in an explicit opt-in
		// configuration. The production chain rejects even valid blob proofs.
		isolated := *cfg
		if tx.Type() == eth.BlobTxType {
			st := executionState(t)
			st.AddBalance(from, big.NewInt(1e18))
			pool := TxPool{chainconfig: cfg, nextBlock: h.Number, signer: signer, currentState: st, currentMaxGas: h.GasLimit}
			if err := pool.validateTx(tx, true); !errors.Is(err, ethcore.ErrTxTypeNotSupported) {
				t.Fatal("blob admitted by pool", err)
			}
			if _, err := ApplyTransaction(cfg, nil, &h.Coinbase, new(GasPool).AddGas(h.GasLimit), st, h, tx, &h.GasUsed, vm.Config{}); !errors.Is(err, ethcore.ErrTxTypeNotSupported) {
				t.Fatal("blob admitted by block", err)
			}
			if err := ValidateExecutionBody(cfg, types.NewBlock(h, types.Transactions{tx}, nil, nil, new(trie.Trie))); !errors.Is(err, ethcore.ErrTxTypeNotSupported) {
				t.Fatal("blob admitted by body", err)
			}
			isolated.BlobBlock = isolated.CancunBlock
			h.BlobGasUsed, h.ExcessBlobGas = new(uint64), new(uint64)
		}
		cfg := &isolated
		if err := validateExecutionGas(cfg, h.Number, tx, nil); err != nil {
			t.Fatal(err)
		}
		st := executionState(t)
		st.AddBalance(from, big.NewInt(1e18))
		if tx.Type() == eth.DynamicFeeTxType {
			st.SetCode(common.Address(to), []byte{0}) // contract, not a fixed-price transfer
		}
		st.Prepare(tx.Hash(), common.Hash{}, 0)
		r, err := ApplyTransaction(cfg, nil, &h.Coinbase, new(GasPool).AddGas(h.GasLimit), st, h, tx, &h.GasUsed, vm.Config{})
		if err != nil || r.Status != 1 || r.GasUsed != tc.gas || r.Type != tx.Type() {
			t.Fatalf("height %d receipt %v: %v", tc.height, r, err)
		}
		if tx.Type() == 4 && !bytes.Equal(st.GetCode(authority), eth.AddressToDelegation(to)) {
			t.Fatal("missing delegation")
		}
		if tx.Type() >= 2 && st.GetBalance(h.Coinbase).Uint64() != 2*tc.gas {
			t.Fatal("wrong priority fee")
		}
		if tx.Type() == 3 {
			*h.BlobGasUsed = tx.BlobGas()
			bad := side.Copy()
			bad.Proofs[0][0] ^= 1
			if err := validateBlobs(cfg, h.Number, signed.WithBlobTxSidecar(bad)); err == nil {
				t.Fatal("invalid KZG proof accepted")
			}
			if err := validateBlobs(cfg, h.Number, signed.WithoutBlobTxSidecar()); err == nil {
				t.Fatal("missing blobs accepted")
			}
		}
		rs := types.Receipts{r}
		b := types.NewBlock(h, types.Transactions{tx}, nil, rs, new(trie.Trie))
		if err := ValidateExecutionBody(cfg, b); err != nil {
			t.Fatal(err)
		}
		db := rawdb.NewMemoryDatabase()
		rawdb.WriteBlock(db, b)
		rawdb.WriteReceipts(db, b.Hash(), b.NumberU64(), rs)
		read := rawdb.ReadBlock(db, b.Hash(), b.NumberU64())
		rawReceipts := rawdb.ReadRawReceipts(db, b.Hash(), b.NumberU64())
		if len(rawReceipts) != 1 || rawReceipts[0].Type != tx.Type() {
			t.Fatal("missing raw receipt type")
		}
		receipts := rawdb.ReadReceipts(db, b.Hash(), b.NumberU64(), cfg)
		if read == nil || read.Transactions()[0].Hash() != common.Hash(signed.Hash()) || len(receipts) != 1 || receipts[0].Type != tx.Type() || types.DeriveSha(receipts, new(trie.Trie)) != b.ReceiptHash() {
			t.Fatalf("type %d database mismatch", tx.Type())
		}
		want, _ := signed.WithoutBlobTxSidecar().MarshalBinary()
		if !bytes.Equal(read.Transactions().GetRlp(0), want) || rs.GetRlp(0)[0] != tx.Type() {
			t.Fatal("incorrect typed trie payload")
		}
		if err := validateEnvelope(cfg, h.Number, read.Transactions()[0]); err != nil {
			t.Fatal(err)
		}
		db.Close()
	}
}

func TestExecutionRevertsAndGas(t *testing.T) {
	cfg := params.MainnetChainConfig
	contract := common.HexToAddress("0x7000")
	run := func(st *state.StateDB, n int64, code string, data []byte, gas uint64) (*ExecutionResult, error) {
		st.SetCode(contract, common.FromHex(code))
		st.Finalise(true)
		h := executionHeader(n)
		msg := types.NewMessage(common.Address{}, &contract, 0, new(big.Int), gas, new(big.Int), data, false)
		ctx := NewEVMContext(msg, h, nil, &h.Coinbase)
		return ApplyMessage(vm.NewEVM(ctx, st, cfg, vm.Config{}), msg, new(GasPool).AddGas(h.GasLimit))
	}
	for _, tc := range []struct {
		n    int64
		code string
		data []byte
		want uint64
	}{
		{400099, "00", []byte{1}, 21068},
		{400100, "00", []byte{1}, 21016},
		{400499, "00", []byte{1}, 21016},
		{400500, "00", []byte{1}, 21040},
		{400100, "6000545060005400", nil, 23208}, // cold and warm SLOAD
		{400299, "413100", nil, 23602},           // COINBASE BALANCE
		{400300, "413100", nil, 21102},
	} {
		r, err := run(executionState(t), tc.n, tc.code, tc.data, 50000)
		if err != nil || r.Failed() || r.UsedGas != tc.want {
			t.Fatalf("%d: gas want %d, got %+v %v", tc.n, tc.want, r, err)
		}
	}
	st := executionState(t)
	// Delegate to a frame that overwrites transient and persistent slot 0,
	// then reverts. The enclosing frame must still see its original value.
	st.SetCode(common.HexToAddress("0x7001"), common.FromHex("602b5f5d602b5f555f5ffd"))
	r, err := run(st, 400400, "602a5f5d5f5f5f5f6170015af4505f5c5f5260205ff3", nil, 100000)
	if err != nil || r.Failed() || new(big.Int).SetBytes(r.ReturnData).Int64() != 42 || st.GetState(contract, common.Hash{}) != (common.Hash{}) {
		t.Fatalf("reverted writes leaked: %+v %v", r, err)
	}
	r, err = run(st, 400400, "5f5c5f5260205ff3", nil, 100000)
	if err != nil || r.Failed() || !bytes.Equal(r.ReturnData, make([]byte, 32)) {
		t.Fatalf("transient storage survived tx: %v %v", r, err)
	}
	for _, n := range []int64{400399, 400400} {
		db := executionState(t)
		db.AddBalance(contract, big.NewInt(17))
		r, err = run(db, n, "617002ff", nil, 100000)
		if err != nil || r.Failed() {
			t.Fatalf("selfdestruct %d: %v %v", n, r, err)
		}
		db.Finalise(true)
		if db.Exist(contract) != (n >= 400400) || db.GetBalance(common.HexToAddress("0x7002")).Uint64() != 17 {
			t.Fatal("EIP-6780", n)
		}
	}
}

func TestExecutionConsensusLimits(t *testing.T) {
	cfg := params.MainnetChainConfig
	if cfg.AmsterdamBlock != nil || cfg.IsAmsterdam(big.NewInt(1<<50)) || cfg.ExecutionConfig(big.NewInt(1<<50)).AmsterdamTime != nil {
		t.Fatal("Amsterdam must be disabled")
	}
	other := *cfg
	other.FixedTransferBlock = nil
	if cfg.CheckExecutionCompatibility(&other, 399999) != nil || cfg.CheckExecutionCompatibility(&other, 400000) == nil {
		t.Fatal("incorrect transfer price DB guard")
	}
	other = *cfg
	other.BlobBlock = other.CancunBlock
	if cfg.CheckExecutionCompatibility(&other, 400399) != nil || cfg.CheckExecutionCompatibility(&other, 400400) == nil {
		t.Fatal("incorrect blob DB guard")
	}
	other = *cfg
	other.OsakaBlock = big.NewInt(400601)
	if cfg.CheckExecutionCompatibility(&other, 400599) != nil || cfg.CheckExecutionCompatibility(&other, 400600) == nil {
		t.Fatal("incorrect Osaka DB guard")
	}
	other.PragueBlock = nil
	if other.CheckConfigForkOrder() == nil {
		t.Fatal("accepted Osaka without Prague")
	}
	for _, n := range []int64{400200, 400201, 400400, 400500, 400600} {
		parent, h := executionHeader(n-1), executionHeader(n)
		h.SetExecutionFees(cfg, parent)
		if err := h.VerifyExecutionFees(cfg, parent); err != nil {
			t.Fatal(err)
		}
		if n == 400200 && h.BaseFee.Uint64() != ethparams.InitialBaseFee {
			t.Fatal("wrong initial base fee")
		}
		bad := types.CopyHeader(h)
		bad.BaseFee.Add(bad.BaseFee, common.Big1)
		if bad.VerifyExecutionFees(cfg, parent) == nil || bad.Hash() == h.Hash() {
			t.Fatal("invalid base fee accepted")
		}
		if n >= 400400 {
			if h.BlobGasUsed != nil || h.ExcessBlobGas != nil || h.BlobFee(cfg) != nil || cfg.ExecutionConfig(h.Number).BlobScheduleConfig != nil {
				t.Fatalf("unwanted blob market at %d", n)
			}
			bad = types.CopyHeader(h)
			bad.BlobGasUsed, bad.ExcessBlobGas = new(uint64), new(uint64)
			if bad.VerifyExecutionFees(cfg, parent) == nil || ValidateExecutionBody(cfg, types.NewBlockWithHeader(bad)) == nil {
				t.Fatal("zero-valued blob header extensions accepted")
			}
		}
	}
	large := executionHeader(400600)
	large.KeyInfo = make([]byte, ethparams.MaxBlockSize)
	if ValidateExecutionBody(cfg, types.NewBlockWithHeader(large)) == nil {
		t.Fatal("oversize block accepted")
	}
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	from := crypto.PubkeyToAddress(key.PublicKey)
	for _, tc := range []struct {
		n      int64
		gas    uint64
		data   []byte
		create bool
		valid  bool
	}{
		{400299, 1000000, make([]byte, 49153), true, true},
		{400300, 1000000, make([]byte, 49153), true, false},
		{400500, 21016, []byte{1}, false, false},
		{400599, 16777217, nil, false, true},
		{400600, 16777217, nil, false, false},
		{400600, 16777216, nil, false, true},
	} {
		tx := types.NewTransaction(0, common.HexToAddress("0xabcd"), new(big.Int), tc.gas, big.NewInt(params.TransferGasPrice), tc.data)
		if tc.create {
			tx = types.NewContractCreation(0, new(big.Int), tc.gas, big.NewInt(params.TransferGasPrice), tc.data)
		}
		signer := types.NewEIP155Signer(cfg.ChainID)
		tx, err = types.SignTx(tx, signer, key)
		if err != nil {
			t.Fatal(err)
		}
		h := executionHeader(tc.n)
		db := executionState(t)
		db.AddBalance(from, big.NewInt(1e18))
		pool := TxPool{chainconfig: cfg, nextBlock: h.Number, signer: signer, currentState: db, currentMaxGas: h.GasLimit}
		if err := pool.validateTx(tx, true); (err == nil) != tc.valid {
			t.Fatalf("pool %d gas %d: %v", tc.n, tc.gas, err)
		}
		_, err = ApplyTransaction(cfg, nil, &h.Coinbase, new(GasPool).AddGas(h.GasLimit), db, h, tx, &h.GasUsed, vm.Config{})
		if (err == nil) != tc.valid {
			t.Fatalf("block %d gas %d: %v", tc.n, tc.gas, err)
		}
	}
}

func TestExecutionPrecompilesAndTrace(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("chain 16166"))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	input := append([]byte{}, digest[:]...)
	for _, word := range []*big.Int{r, s, key.X, key.Y} {
		input = append(input, word.FillBytes(make([]byte, 32))...)
	}
	for _, n := range []int64{400499, 400500, 400599, 400600} {
		st := executionState(t)
		h := executionHeader(n)
		trace := vm.NewStructLogger(nil)
		env := vm.NewEVM(vm.Context{BlockNumber: h.Number, GasPrice: new(big.Int), Difficulty: h.Difficulty}, st, params.MainnetChainConfig, vm.Config{Tracer: trace, Debug: true})
		call := func(to string, in []byte) ([]byte, error) {
			out, _, err := env.Call(vm.AccountRef(common.Address{}), common.HexToAddress(to), in, 1000000, new(big.Int))
			return out, err
		}
		out, err := call("0x100", input)
		if err != nil || (new(big.Int).SetBytes(out).Uint64() == 1) != (n >= 400600) {
			t.Fatalf("P256VERIFY at %d: %x %v", n, out, err)
		}
		out, err = call("0x0b", make([]byte, 256))
		if err != nil || (len(out) == 128) != (n >= 400500) {
			t.Fatalf("BLS G1ADD at %d: %x %v", n, out, err)
		}
		modexp := make([]byte, 96)
		modexp[30], modexp[31] = 4, 1
		if _, err := call("0x05", modexp); (err != nil) != (n >= 400600) {
			t.Fatalf("EIP-7823 at %d: %v", n, err)
		}
		if n == 400600 {
			st.SetCode(common.HexToAddress("0x7777"), common.FromHex("5f1e00"))
			if _, err := call("0x7777", nil); err != nil {
				t.Fatal(err)
			}
			logs := trace.StructLogs()
			if len(logs) != 3 || logs[0].OpName() != "PUSH0" || logs[1].OpName() != "CLZ" {
				t.Fatalf("trace lost: %v", logs)
			}
		}
	}
}

// Exercise the original Hashimoto full/light paths on a reduced test DAG.
// NewTester uses ModeTest, which still checks the nonce and mix digest.
func TestExecutionForksKeepPoW(t *testing.T) {
	engine := ethash.NewTester()
	defer engine.Close()
	engine.SetThreads(1)
	for _, n := range []uint64{399999, 400000, 400100, 400200, 400300, 400400, 400500, 400600} {
		candidate := types.NewCandidate(common.Hash{}, big.NewInt(2), 374521, n, nil, nil, "", "", 0)
		sealed, err := engine.SealCandidate(candidate, nil)
		if err != nil || sealed == nil {
			t.Fatalf("sealing failed at %d: %v", n, err)
		}
		if err := engine.VerifyCandidate(nil, sealed); err != nil {
			t.Fatalf("PoW rejected at %d: %v", n, err)
		}
		sealed.KeyCandidate.MixDigest[0] ^= 1
		if err := engine.VerifyCandidate(nil, sealed); err == nil {
			t.Fatalf("invalid PoW accepted at %d", n)
		}
	}
}

func TestExecutionEmptyKeyBlocks(t *testing.T) {
	cfg := params.MainnetChainConfig
	engine := ethash.NewNormal()
	bc := &BlockChain{chainConfig: cfg, engine: engine}
	builder, verifier := executionState(t), executionState(t)
	parent := executionHeader(400499)
	addr := common.Address(ethparams.HistoryStorageAddress)
	for n := int64(400500); n < 400503; n++ {
		h := executionHeader(n)
		h.Time = parent.Time + 1
		h.ParentHash = parent.Hash()
		h.BlockType = types.Key_Block
		h.SetExecutionFees(cfg, parent)
		PrepareExecutionState(cfg, h, builder)
		ethash.AccumulateRewards(cfg, builder, h, nil)
		h.Root = builder.IntermediateRoot(false)
		block := types.NewBlock(h, nil, nil, nil, new(trie.Trie))
		rs, _, gas, err := NewStateProcessor(cfg, bc, engine).Process(block, verifier, vm.Config{})
		if err != nil || gas != 0 || len(rs) != 0 {
			t.Fatal("empty key block", gas, err)
		}
		if err := NewBlockValidator(cfg, bc, engine).ValidateState(block, verifier, rs, gas); err != nil {
			t.Fatal(err)
		}
		key := common.BigToHash(big.NewInt((n - 1) % 8191))
		if verifier.GetState(addr, key) != parent.Hash() || verifier.GetNonce(addr) != 1 {
			t.Fatalf("history not updated at %d", n)
		}
		parent = block.Header()
	}
	// EIP-7892 is an independent, opt-in change of blob parameters.
	local := *cfg
	local.BPO1Block = big.NewInt(540000)
	local.BPO2Block = big.NewInt(560000)
	if local.CheckConfigForkOrder() == nil || local.ExecutionConfig(big.NewInt(560000)).BPO1Time != nil {
		t.Fatal("BPO enabled on a network without blobs")
	}
	local.BlobBlock = local.CancunBlock
	if err := local.CheckConfigForkOrder(); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int64{400600, 540000, 560000} {
		active := local.ExecutionConfig(big.NewInt(n))
		if active.IsBPO1(big.NewInt(n), 0) != (n >= 540000) || active.IsBPO2(big.NewInt(n), 0) != (n >= 560000) {
			t.Fatal("BPO schedule", n)
		}
	}
}

// TestExecutionOpcodeSpace compares actual bytecode dispatch against Ethereum
// execution-specs c6b189512483884d9cf10faef40bd186703a0803, per fork's
// vm/instructions/__init__.py. 0xfe is deliberately invalid. The PoW meaning
// of 0x44 and the new instructions' return values are tested separately.
func TestExecutionOpcodeSpace(t *testing.T) {
	cfg := params.MainnetChainConfig
	addr := common.HexToAddress("0x8001")
	for _, height := range []int64{399999, 400000, 400099, 400100, 400199, 400200, 400299, 400300, 400399, 400400, 400499, 400500, 400599, 400600, 400601} {
		h := executionHeader(height)
		st := executionState(t)
		sender := common.HexToAddress("0x8002")
		msg := types.NewMessage(sender, &addr, 0, new(big.Int), 1000000, new(big.Int), nil, false)
		ctx := NewEVMContext(msg, h, nil, &h.Coinbase)
		ctx.BlobBaseFee = h.BlobFee(cfg)
		active := 0
		for i := 0; i <= 0xff; i++ {
			// Start with Istanbul, then add each fork's delta independently
			// of the implementation's chain rules and opcode lookup tables.
			want := i <= 0x0b || (0x10 <= i && i <= 0x1d) || i == 0x20 ||
				(0x30 <= i && i <= 0x47) || (0x50 <= i && i <= 0x5b) ||
				(0x60 <= i && i <= 0xa4) || (0xf0 <= i && i <= 0xf5) ||
				i == 0xfa || i == 0xfd || i == 0xff ||
				(height >= 400200 && i == 0x48) || (height >= 400300 && i == 0x5f) ||
				(height >= 400400 && (i == 0x49 || i == 0x4a || (0x5c <= i && i <= 0x5e))) ||
				(height >= 400600 && i == 0x1e)
			// Seventeen zero operands cover even SWAP16. Use a valid
			// destination for JUMP and zero lengths for copies and calls.
			code := bytes.Repeat([]byte{0x60, 0}, 17)
			if i == 0x56 {
				code[len(code)-1] = byte(len(code) + 1)
			}
			code = append(code, byte(i))
			if i == 0x56 {
				code = append(code, 0x5b)
			}
			snap := st.Snapshot()
			st.SetCode(addr, code)
			machine := vm.NewEVM(ctx, st, cfg, vm.Config{})
			_, _, err := machine.Call(vm.AccountRef(sender), addr, nil, msg.Gas(), new(big.Int))
			st.RevertToSnapshot(snap)
			if !want {
				var old *vm.ErrInvalidOpCode
				var modern *ethvm.ErrInvalidOpCode
				if !errors.As(err, &old) && !errors.As(err, &modern) {
					t.Fatalf("height %d: reserved 0x%02x did not raise invalid opcode: %v", height, i, err)
				}
				continue
			}
			if i == 0xfd {
				if !errors.Is(err, vm.ErrExecutionReverted) {
					t.Fatalf("height %d: REVERT returned %v", height, err)
				}
			} else if err != nil {
				t.Fatalf("height %d: opcode 0x%02x: %v", height, i, err)
			}
			active++
		}
		// The precompile table is independent of the opcode table. Check
		// every allocated address and the adjacent unallocated addresses.
		input := make([]byte, 96)
		input[31], input[63], input[95] = 32, 32, 32 // charge MODEXP even before EIP-2565
		for _, id := range []int64{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 255, 256, 257} {
			address := common.BigToAddress(big.NewInt(id))
			want := (id >= 1 && id <= 9) || (id == 10 && height >= 400400) ||
				(id >= 11 && id <= 17 && height >= 400500) || (id == 256 && height >= 400600)
			snap := st.Snapshot()
			m := vm.NewEVM(ctx, st, cfg, vm.Config{})
			_, left, err := m.Call(vm.AccountRef(sender), address, input, msg.Gas(), new(big.Int))
			st.RevertToSnapshot(snap)
			// Invalid input to a precompile may fail. An empty EOA always
			// succeeds without using any execution gas.
			if (err != nil || left != msg.Gas()) != want || (height >= 400000 && IsFixedTransferRecipient(cfg, h.Number, st, &address) == want) {
				t.Fatalf("height %d address 0x%x: want precompile %t, left %d err %v", height, id, want, left, err)
			}
		}
		t.Logf("height %d: %d active, %d invalid", height, active, 256-active)
	}
}

// Check signed price enforcement and settlement independently. A contract
// containing only STOP also consumes 21,000 gas but keeps dynamic pricing.
func TestExecutionTransferFeeAccounting(t *testing.T) {
	cfg := params.MainnetChainConfig
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	from := crypto.PubkeyToAddress(key.PublicKey)
	to := common.HexToAddress("0x8001")
	signer := types.NewEIP155Signer(cfg.ChainID)
	const gwei = int64(params.GWei)
	for _, tc := range []struct {
		name                            string
		kind                            byte
		parentBase, cap, tip, wantPrice int64
	}{
		{"legacy-high-base", 0, 1100000000, gwei, 0, 0},
		{"type-one-high-base", 1, 1100000000, gwei, 0, 0},
		{"legacy-lower", 0, 800000000, gwei - 1, 0, gwei - 1},
		{"type-one-higher", 1, 800000000, gwei + 1, 0, gwei + 1},
		{"type-two-minimal-base", 2, 1, gwei, gwei, gwei},
		{"legacy-default", 0, 800000000, gwei, 0, gwei},
		{"legacy-higher", 0, 800000000, 2 * gwei, 0, 2 * gwei},
		{"empty-access-list", 1, 800000000, gwei, 0, gwei},
		{"dynamic-default", 2, 800000000, gwei, 200000000, gwei},
		{"dynamic-lower-tip", 2, 800000000, gwei, 100000000, 900000000},
		{"dynamic-higher-tip", 2, 800000000, 2 * gwei, 400000000, 1200000000},
		{"one-gwei-base", 2, gwei, 2 * gwei, 200000000, 1200000000},
		{"one-gwei-cap", 2, gwei, gwei, 200000000, gwei},
		{"base-above-cap", 2, 1100000000, gwei, 200000000, 0},
	} {
		for _, contract := range []bool{false, true} {
			name := "transfer/"
			if contract {
				name = "contract/"
			}
			t.Run(name+tc.name, func(t *testing.T) {
				parent, h := executionHeader(400599), executionHeader(400600)
				parent.BaseFee = big.NewInt(tc.parentBase)
				parent.GasUsed = parent.GasLimit / 2
				h.SetExecutionFees(cfg, parent)
				if err := h.VerifyExecutionFees(cfg, parent); err != nil || h.BaseFee.Int64() != tc.parentBase {
					t.Fatal("base fee", h.BaseFee, err)
				}
				value, limit := big.NewInt(12345), uint64(50000)
				var tx *types.Transaction
				switch tc.kind {
				case 0:
					tx = types.NewTransaction(0, to, value, limit, big.NewInt(tc.cap), nil)
				case 1:
					tx = types.NewTypedTransaction(&eth.AccessListTx{ChainID: cfg.ChainID, To: (*ethcommon.Address)(&to), Gas: limit, GasPrice: big.NewInt(tc.cap), Value: value})
				case 2:
					tx = types.NewTypedTransaction(&eth.DynamicFeeTx{ChainID: cfg.ChainID, To: (*ethcommon.Address)(&to), Gas: limit, GasFeeCap: big.NewInt(tc.cap), GasTipCap: big.NewInt(tc.tip), Value: value})
				}
				tx, err := types.SignTx(tx, signer, key)
				if err != nil {
					t.Fatal(err)
				}
				st := executionState(t)
				initial := big.NewInt(params.Ether)
				st.AddBalance(from, initial)
				if contract {
					st.SetCode(to, []byte{0})
				}
				st.Finalise(true)
				pool := TxPool{chainconfig: cfg, signer: signer, currentState: st, gasPrice: big.NewInt(1), all: newTxLookup()}
				pool.setNextBlock(parent)
				wantPrice := tc.wantPrice
				if !contract && tc.parentBase > gwei && tc.cap == gwei {
					wantPrice = gwei
				}
				reject := !contract && wantPrice != gwei
				for _, local := range []bool{false, true} {
					err := pool.validateTx(tx, local)
					if (reject && !errors.Is(err, ErrTransferPrice)) || (!reject && err != nil) {
						t.Fatalf("local %v reject %v err %v", local, reject, err)
					}
				}
				st.Prepare(tx.Hash(), common.Hash{}, 0)
				r, err := ApplyTransaction(cfg, nil, &h.Coinbase, new(GasPool).AddGas(h.GasLimit), st, h, tx, &h.GasUsed, vm.Config{})
				if reject || wantPrice == 0 {
					wantErr := ErrTransferPrice
					if contract {
						wantErr = ethcore.ErrFeeCapTooLow
					}
					if !errors.Is(err, wantErr) || r != nil || st.GetBalance(from).Cmp(initial) != 0 || h.GasUsed != 0 || st.GetNonce(from) != 0 {
						t.Fatalf("expected rejection without charge: %v", err)
					}
					return
				}
				if err != nil || r.Status != types.ReceiptStatusSuccessful || r.GasUsed != 21000 || st.GetBalance(to).Cmp(value) != 0 {
					t.Fatalf("receipt %+v err %v", r, err)
				}
				fee := new(big.Int).Sub(initial, st.GetBalance(from))
				fee.Sub(fee, value)
				tip := st.GetBalance(h.Coinbase)
				burn := new(big.Int).Sub(fee, tip)
				if fee.Cmp(big.NewInt(21000*wantPrice)) != 0 || burn.Cmp(big.NewInt(21000*min(tc.parentBase, wantPrice))) != 0 ||
					h.BaseFee.Int64() != tc.parentBase || tx.EffectiveGasPrice(h.BaseFee).Cmp(big.NewInt(wantPrice)) != 0 {
					t.Fatalf("price %d gas %d paid %v tip %v burn %v", wantPrice, r.GasUsed, fee, tip, burn)
				}
				t.Logf("type %d gas %d paid %v tip %v burn %v", tx.Type(), r.GasUsed, fee, tip, burn)
			})
		}
	}
}

func TestExecutionTransferActivation(t *testing.T) {
	cfg := params.MainnetChainConfig
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	from, to := crypto.PubkeyToAddress(key.PublicKey), common.HexToAddress("0x8001")
	signer := types.NewEIP155Signer(cfg.ChainID)
	tx, err := types.SignTx(types.NewTransaction(0, to, big.NewInt(1), 50000, big.NewInt(2*params.GWei), nil), signer, key)
	if err != nil {
		t.Fatal(err)
	}
	st := executionState(t)
	st.AddBalance(from, big.NewInt(params.Ether))
	st.Finalise(true)
	pool := TxPool{chainconfig: cfg, signer: signer, currentState: st, gasPrice: big.NewInt(1), all: newTxLookup(), locals: newAccountSet(signer), pendingNonces: newTxNoncer(st), pending: map[common.Address]*txList{from: newTxList(true)}}
	pool.priced = newTxPricedList(pool.all)
	pool.setNextBlock(executionHeader(399998))
	if err := pool.validateTx(tx, false); err != nil {
		t.Fatal(err)
	}
	pool.pending[from].Add(tx, 10)
	pool.all.Add(tx, false)
	pool.priced.Put(tx)
	pool.setNextBlock(executionHeader(399999))
	if pool.Has(tx.Hash()) || pool.pending[from] != nil || !errors.Is(pool.validateTx(tx, false), ErrTransferPrice) {
		t.Fatal("wrongly priced transfer survived fork")
	}
	for _, n := range []int64{399999, 400000, 400099, 400100, 400200, 400600} {
		h := executionHeader(n)
		db := st.Copy()
		receipt, err := ApplyTransaction(cfg, nil, &h.Coinbase, new(GasPool).AddGas(h.GasLimit), db, h, tx, &h.GasUsed, vm.Config{})
		if n < 400000 {
			if err != nil || receipt.GasUsed != 21000 || db.GetBalance(h.Coinbase).Int64() != 42000000000000 {
				t.Fatal("changed historical price", n, err)
			}
		} else if !errors.Is(err, ErrTransferPrice) || h.GasUsed != 0 || db.GetNonce(from) != 0 {
			t.Fatal("block accepted wrong price", n, err)
		}
	}

	// A delegated recipient runs code even when calldata is empty.
	target := common.HexToAddress("0x8002")
	st.SetCode(target, common.FromHex("600160005500"))
	st.SetCode(to, eth.AddressToDelegation(ethcommon.Address(target)))
	st.Finalise(true)
	pool.setNextBlock(executionHeader(400599))
	if err := pool.validateTx(tx, false); err != nil {
		t.Fatal("delegation rejected", err)
	}
	h := executionHeader(400600)
	receipt, err := ApplyTransaction(cfg, nil, &h.Coinbase, new(GasPool).AddGas(h.GasLimit), st, h, tx, &h.GasUsed, vm.Config{})
	if err != nil || receipt.Status != 1 || receipt.GasUsed <= 21000 || st.GetState(to, common.Hash{}) != common.BigToHash(big.NewInt(1)) {
		t.Fatal("delegation did not execute", receipt, err)
	}
}
