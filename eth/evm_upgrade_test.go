package eth

import (
	"context"
	"errors"
	"math/big"
	"testing"

	"github.com/cypherium/cypher/accounts"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/common/hexutil"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/state"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/internal/ethapi"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/rpc"
	"github.com/cypherium/cypher/trie"

	ethcommon "github.com/ethereum/go-ethereum/common"
	eth "github.com/ethereum/go-ethereum/core/types"
)

func TestPendingExecutionAtEIP2565(t *testing.T) {
	cfg := params.MainnetChainConfig
	for _, height := range []int64{399998, 399999, 400000} {
		parent := types.NewBlockWithHeader(&types.Header{Number: big.NewInt(height)})
		header := pendingExecutionHeader(parent, cfg)
		if cfg.IsEIP2565(header.Number) != (height >= 399999) {
			t.Fatalf("wrong pending gas schedule for head %d", height)
		}
		if height >= 399999 && (header.Number.Int64() != height+1 || header.ParentHash != parent.Hash()) {
			t.Fatalf("incorrect pending parent at %d", height)
		}
		if parent.Number().Int64() != height || cfg.IsEIP2565(parent.Number()) != (height >= 400000) {
			t.Fatalf("changed historical context at %d", height)
		}
	}
}

// Supply fresh, isolated state to each binary-search attempt by DoEstimateGas.
type forkEstimateBackend struct {
	ethapi.Backend
	parent *types.Block
	db     state.Database
}

func (b *forkEstimateBackend) StateAndHeaderByNumberOrHash(_ context.Context, ref rpc.BlockNumberOrHash) (*state.StateDB, *types.Header, error) {
	st, err := state.New(common.Hash{}, b.db, nil)
	if err != nil {
		return nil, nil, err
	}
	st.AddBalance(common.Address{}, big.NewInt(1e18))
	if n, ok := ref.Number(); ok && n == rpc.PendingBlockNumber {
		return st, pendingExecutionHeader(b.parent, params.MainnetChainConfig), nil
	}
	return st, b.parent.Header(), nil
}

func (b *forkEstimateBackend) ChainConfig() *params.ChainConfig { return params.MainnetChainConfig }
func (b *forkEstimateBackend) CurrentBlock() *types.Block       { return b.parent }

func (b *forkEstimateBackend) GetEVM(_ context.Context, msg core.Message, st *state.StateDB, h *types.Header) (*vm.EVM, func() error, error) {
	ctx := core.NewEVMContext(msg, h, nil, &h.Coinbase)
	return vm.NewEVM(ctx, st, params.MainnetChainConfig, vm.Config{}), func() error { return nil }, nil
}

func TestPendingExecutionGasEstimate(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	b := &forkEstimateBackend{
		parent: types.NewBlockWithHeader(&types.Header{Number: big.NewInt(399999), GasLimit: 700000000}),
		db:     state.NewDatabase(db),
	}
	for _, tc := range []struct {
		to    string
		block rpc.BlockNumber
		want  hexutil.Uint64
	}{
		{"0xabcd", rpc.LatestBlockNumber, 21000},
		{"0xabcd", rpc.PendingBlockNumber, 21000},
		{"0x05", rpc.LatestBlockNumber, 21000},
		{"0x05", rpc.PendingBlockNumber, 21200},
	} {
		to, limit := common.HexToAddress(tc.to), hexutil.Uint64(50000)
		args := ethapi.CallArgs{To: &to, Gas: &limit, Value: (*hexutil.Big)(big.NewInt(1))}
		gas, err := ethapi.DoEstimateGas(context.Background(), b, args, rpc.BlockNumberOrHashWithNumber(tc.block), 0)
		if err != nil || gas != tc.want {
			t.Fatalf("to %s block %v: got %d, want %d, err %v", tc.to, tc.block, gas, tc.want, err)
		}
	}
}

func (b *forkEstimateBackend) HeaderByNumber(ctx context.Context, n rpc.BlockNumber) (*types.Header, error) {
	return &types.Header{Number: big.NewInt(int64(n)), Time: 1777777777000}, nil
}

func TestPendingExecutionStages(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	backend := &forkEstimateBackend{db: state.NewDatabase(db)}
	to := common.HexToAddress("0x1234")
	limit := hexutil.Uint64(50000)
	ref := rpc.BlockNumberOrHashWithNumber(rpc.PendingBlockNumber)
	for _, n := range []int64{400099, 400199, 400299, 400399, 400499, 400599, 400600} {
		parent := &types.Header{Number: big.NewInt(n), GasLimit: 700000000}
		if n >= 400200 {
			parent.BaseFee = big.NewInt(100)
		}
		backend.parent = types.NewBlockWithHeader(parent)
		args := ethapi.CallArgs{To: &to, Gas: &limit, Value: (*hexutil.Big)(big.NewInt(1))}
		if n >= 400199 {
			args.MaxFeePerGas = (*hexutil.Big)(big.NewInt(2000000000))
			args.MaxPriorityFeePerGas = (*hexutil.Big)(big.NewInt(10))
		}
		for _, expected := range []hexutil.Uint64{21000, 25300} {
			if expected != 21000 {
				args.AccessList = &eth.AccessList{{Address: ethcommon.Address(to), StorageKeys: []ethcommon.Hash{{1}}}}
			}
			got, err := ethapi.DoEstimateGas(context.Background(), backend, args, ref, 0)
			if err != nil || got != expected {
				t.Fatalf("head %d: want %d got %d err %v", n, expected, got, err)
			}
		}
		data, err := ethapi.NewPublicEthereumAPI(backend).Config(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, stage := range []string{"current", "next", "last"} {
			if config, ok := data[stage].(map[string]interface{}); ok && config["blobSchedule"] != nil {
				t.Fatalf("RPC advertised a blob schedule for %s at %d", stage, n)
			}
		}
		if data["current"].(map[string]interface{})["activationBlock"] != uint64(n/100*100) {
			t.Fatalf("wrong current fork at %d: %v", n, data)
		}
		if n >= 400600 {
			if data["next"] != nil || data["last"] != nil {
				t.Fatalf("Amsterdam advertised: %v", data)
			}
		} else if data["next"].(map[string]interface{})["activationBlock"] != uint64(n+1) ||
			data["last"].(map[string]interface{})["activationBlock"] != uint64(400600) {
			t.Fatalf("wrong upcoming forks at %d: %v", n, data)
		}
	}
}

type feeBackend struct {
	*forkEstimateBackend
	receipts types.Receipts
}

func (b *feeBackend) HeaderByNumber(context.Context, rpc.BlockNumber) (*types.Header, error) {
	return b.parent.Header(), nil
}
func (b *feeBackend) BlockByNumber(context.Context, rpc.BlockNumber) (*types.Block, error) {
	return b.parent, nil
}
func (b *feeBackend) GetReceipts(context.Context, common.Hash) (types.Receipts, error) {
	return b.receipts, nil
}

func TestExecutionFeeHistory(t *testing.T) {
	h := &types.Header{Number: big.NewInt(400600), GasLimit: 700000000, GasUsed: 42000, BaseFee: big.NewInt(100)}
	to := common.HexToAddress("0x7000")
	txs := types.Transactions{
		types.NewTransaction(0, to, big.NewInt(1), 21000, big.NewInt(120), nil),
		types.NewTypedTransaction(&eth.DynamicFeeTx{ChainID: big.NewInt(16166), GasTipCap: big.NewInt(2), GasFeeCap: big.NewInt(200), Gas: 21000, To: (*ethcommon.Address)(&to)}),
	}
	rs := types.Receipts{{GasUsed: 21000, CumulativeGasUsed: 21000}, {Type: 2, GasUsed: 21000, CumulativeGasUsed: 42000}}
	b := &feeBackend{&forkEstimateBackend{parent: types.NewBlock(h, txs, nil, rs, new(trie.Trie))}, rs}
	api := ethapi.NewPublicEthereumAPI(b)
	out, err := api.FeeHistory(context.Background(), 1, rpc.LatestBlockNumber, []float64{25, 75})
	if err != nil {
		t.Fatal(err)
	}
	if api.BlobBaseFee() != nil || out["baseFeePerBlobGas"] != nil || out["blobGasUsedRatio"] != nil {
		t.Fatal("unexpected blob fees", out)
	}
	prices := out["baseFeePerGas"].([]*hexutil.Big)
	tips := out["reward"].([][]*hexutil.Big)[0]
	if len(prices) != 2 || prices[0].ToInt().Uint64() != 100 || prices[1].ToInt().Uint64() != 88 || tips[0].ToInt().Uint64() != 2 || tips[1].ToInt().Uint64() != 20 {
		t.Fatal(out)
	}
	if _, err := api.FeeHistory(context.Background(), 1, rpc.LatestBlockNumber, []float64{75, 25}); err == nil {
		t.Fatal("unordered percentiles accepted")
	}
}

func (b *forkEstimateBackend) AccountManager() *accounts.Manager { return nil }
func (b *forkEstimateBackend) SuggestPrice(context.Context) (*big.Int, error) {
	return big.NewInt(3 * params.GWei), nil
}

func TestPendingExecutionTransferPrice(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	b := &forkEstimateBackend{db: state.NewDatabase(db)}
	api := ethapi.NewPublicTransactionPoolAPI(b, nil)
	ctx := context.Background()
	to, gas, nonce := common.HexToAddress("0x8001"), hexutil.Uint64(50000), hexutil.Uint64(0)
	for _, n := range []int64{399998, 399999, 400199, 400399, 400599, 400600} {
		h := &types.Header{Number: big.NewInt(n), GasLimit: 700000000}
		if n >= 400200 {
			h.BaseFee = big.NewInt(2 * params.GWei)
		}
		b.parent = types.NewBlockWithHeader(h)
		args := ethapi.SendTxArgs{To: &to, Gas: &gas, Nonce: &nonce}
		want := int64(params.GWei)
		if n < 399999 {
			want *= 3
		}
		price, err := ethapi.NewPublicEthereumAPI(b).GasPrice(ctx)
		if err != nil || price.ToInt().Int64() != want {
			t.Fatal(n, price, err)
		}
		fill, err := api.FillTransaction(ctx, args)
		if err != nil || fill.Tx.GasPrice().Int64() != want {
			t.Fatal(n, fill, err)
		}
		if n < 399999 {
			continue
		}
		wrong := args
		wrong.GasPrice = (*hexutil.Big)(big.NewInt(params.GWei + 1))
		if _, err := api.FillTransaction(ctx, wrong); !errors.Is(err, core.ErrTransferPrice) {
			t.Fatal("bad transfer price", n, err)
		}
		data := hexutil.Bytes{1}
		call := args
		call.Input = &data
		if result, err := api.FillTransaction(ctx, call); err != nil || result.Tx.GasPrice().Int64() != 3*params.GWei {
			t.Fatal("fee oracle", n, err)
		}
		if n >= 400199 {
			kind := hexutil.Uint64(eth.DynamicFeeTxType)
			args.Type = &kind
			result, err := api.FillTransaction(ctx, args)
			if err != nil || result.Tx.Type() != 2 || result.Tx.GasPrice().Int64() != want || result.Tx.Typed().GasTipCap().Int64() != want {
				t.Fatal("dynamic defaults", n, err)
			}
		}
		if n >= 400399 {
			ref := rpc.BlockNumberOrHashWithNumber(rpc.PendingBlockNumber)
			call := ethapi.CallArgs{To: &to, Gas: &gas, BlobVersionedHashes: []ethcommon.Hash{{1}}, MaxFeePerBlobGas: (*hexutil.Big)(big.NewInt(1))}
			if _, err := ethapi.DoEstimateGas(ctx, b, call, ref, 0); err == nil {
				t.Fatal("blob estimate available", n)
			}
			call.BlobVersionedHashes, call.MaxFeePerBlobGas = nil, nil
			call.GasPrice = price
			if got, err := ethapi.DoEstimateGas(ctx, b, call, ref, 0); err != nil || got != 21000 {
				t.Fatal("transfer estimate above 1 gwei base", n, got, err)
			}
		}
	}
}
