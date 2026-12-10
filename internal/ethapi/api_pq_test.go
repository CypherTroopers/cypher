package ethapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/common/hexutil"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/state"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/rpc"
)

func TestPQHeaderRPCPreservesFinalityCertificate(t *testing.T) {
	pq, err := types.EncodeSTARKQC([]byte("opaque proof bytes"))
	if err != nil {
		t.Fatal(err)
	}
	hybrid, err := types.EncodeHybridSTARKQC(bytes.Repeat([]byte{0x24}, 32), pq)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := types.EncodeFinalityQC(8, hybrid)
	if err != nil {
		t.Fatal(err)
	}
	header := &types.Header{Number: big.NewInt(20), Difficulty: big.NewInt(1), Extra: []byte{},
		KeyInfo: []byte{1, 2, 3}, SignInfo: types.SignInfo{Signature: certificate, Exceptions: []byte{7}}}
	encoded, err := json.Marshal(RPCMarshalHeader(header))
	if err != nil {
		t.Fatal(err)
	}
	var decoded types.Header
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded.SignInfo.Signature, certificate) || !bytes.Equal(decoded.SignInfo.Exceptions, header.SignInfo.Exceptions) ||
		!bytes.Equal(decoded.KeyInfo, header.KeyInfo) || decoded.Hash() != header.Hash() {
		t.Fatal("RPC discarded finality or key information")
	}
	if !bytes.Contains(encoded, []byte(`"signature":"0x`)) || !bytes.Contains(encoded, []byte(`"exceptions":"0x07"`)) {
		t.Fatal("RPC certificate fields are not canonical hex byte strings")
	}
}

// Embed unused Backend methods so an unexpected RPC dependency fails the test.
// The methods below execute the actual EVM and StateTransition.
type pqCallBackend struct {
	Backend
	config     *params.ChainConfig
	state      *state.StateDB
	header     *types.Header
	stateLoads int
	lastBlock  rpc.BlockNumberOrHash
}

func newPQCallBackend(t *testing.T, height int64) *pqCallBackend {
	t.Helper()
	db := rawdb.NewMemoryDatabase()
	t.Cleanup(func() { db.Close() })
	statedb, err := state.New(common.Hash{}, state.NewDatabase(db), nil)
	if err != nil {
		t.Fatal(err)
	}
	config := *params.AllEthashProtocolChanges
	config.ChainID = big.NewInt(16166)
	config.PQBlock, config.PQKeyRegistrationBlock = big.NewInt(1), big.NewInt(5)
	config.PQConsensusBlock = big.NewInt(10)
	config.PQTxBlock, config.PQStarkQCBlock = big.NewInt(20), big.NewInt(20)
	config.PQDefaultBlock, config.PQRetireLegacyBlock = big.NewInt(30), big.NewInt(40)
	config.PQMigrationDelayBlocks = 3
	return &pqCallBackend{
		config: &config, state: statedb,
		header: &types.Header{Number: big.NewInt(height), GasLimit: 5000000, Difficulty: big.NewInt(1)},
	}
}

func (b *pqCallBackend) StateAndHeaderByNumberOrHash(_ context.Context, block rpc.BlockNumberOrHash) (*state.StateDB, *types.Header, error) {
	b.stateLoads++
	b.lastBlock = block
	return b.state, types.CopyHeader(b.header), nil
}
func (b *pqCallBackend) ChainConfig() *params.ChainConfig { return b.config }
func (b *pqCallBackend) RPCGasCap() uint64                { return b.header.GasLimit }
func (b *pqCallBackend) GetEVM(_ context.Context, msg core.Message, statedb *state.StateDB, header *types.Header) (*vm.EVM, func() error, error) {
	ctx := vm.Context{
		CanTransfer: core.CanTransfer, Transfer: core.Transfer,
		GetHash: func(uint64) common.Hash { return common.Hash{} },
		Origin:  msg.From(), GasPrice: msg.GasPrice(), Coinbase: header.Coinbase,
		GasLimit: header.GasLimit, BlockNumber: new(big.Int).Set(header.Number),
		Time: new(big.Int).SetUint64(header.Time), Difficulty: new(big.Int).Set(header.Difficulty),
	}
	return vm.NewEVM(ctx, statedb, b.config, vm.Config{}), statedb.Error, nil
}

func pqRPCType(typ uint8) *hexutil.Uint64 {
	value := hexutil.Uint64(typ)
	return &value
}

func TestPQEstimateGasIncludesAuthenticationAndPayload(t *testing.T) {
	from, to := common.Address{1}, common.Address{2}
	pending := rpc.BlockNumberOrHashWithNumber(rpc.PendingBlockNumber)
	for _, height := range []int64{19, 20, 21, 29, 30, 31} {
		b := newPQCallBackend(t, height)
		args := CallArgs{Type: pqRPCType(types.PQTxType), From: &from, To: &to}
		gas, err := DoEstimateGas(context.Background(), b, args, pending, b.RPCGasCap())
		if height < 20 {
			if !errors.Is(err, types.ErrPQTxNotActive) {
				t.Fatalf("height %d: %v", height, err)
			}
			continue
		}
		if err != nil || gas != 298776 {
			t.Fatalf("height %d: empty PQ transfer gas = %d, error %v", height, gas, err)
		}
		if b.stateLoads != 1 || b.lastBlock != pending || b.state.GetNonce(from) != 0 {
			t.Fatal("estimation did not retain one pending snapshot without writes")
		}
		data := hexutil.Bytes{0, 1, 0, 2}
		args.Data = &data
		gas, err = DoEstimateGas(context.Background(), b, args, pending, b.RPCGasCap())
		if err != nil || gas != 298920 {
			t.Fatalf("PQ calldata gas = %d, error %v", gas, err)
		}
	}
	b := newPQCallBackend(t, 20)
	args := CallArgs{Type: pqRPCType(types.PQTxType), From: &from, To: &to}
	if _, err := DoEstimateGas(context.Background(), b, args, pending, 298775); err == nil || !strings.Contains(err.Error(), "gas required exceeds allowance") {
		t.Fatalf("gas cap below PQ intrinsic cost: %v", err)
	}
}

func TestPQCallTypeDoesNotTruncateAndLegacyReadsSurviveP3(t *testing.T) {
	from, to := common.Address{1}, common.Address{2}
	b := newPQCallBackend(t, 30)
	b.state.SetCode(to, common.FromHex("0x602a60005260206000f3"))
	block := rpc.BlockNumberOrHashWithNumber(rpc.PendingBlockNumber)
	args := CallArgs{From: &from, To: &to}
	result, err := DoCall(context.Background(), b, args, block, nil, vm.Config{}, 0, b.RPCGasCap())
	if err != nil || result.Failed() || len(result.Return()) != 32 || result.Return()[31] != 42 {
		t.Fatalf("untyped read-only eth_call stopped at P3: result %v, error %v", result, err)
	}
	if _, err := DoEstimateGas(context.Background(), b, args, block, b.RPCGasCap()); !errors.Is(err, types.ErrLegacyTxFrozen) {
		t.Fatalf("legacy transaction was estimated after P3: %v", err)
	}
	args.Type = pqRPCType(types.LegacyTxType)
	if _, err := DoCall(context.Background(), b, args, block, nil, vm.Config{}, 0, b.RPCGasCap()); !errors.Is(err, types.ErrLegacyTxFrozen) {
		t.Fatalf("explicit legacy simulation ignored P3: %v", err)
	}
	for _, value := range []uint64{1, 0xff, 0x100, 0x150, ^uint64(0)} {
		typ := hexutil.Uint64(value)
		args.Type = &typ
		if _, err := args.ToMessage(b.RPCGasCap()); !errors.Is(err, types.ErrTxTypeNotSupported) {
			t.Fatalf("type 0x%x was silently truncated or accepted: %v", value, err)
		}
	}
}

func TestPQMigrationCommitEstimateUsesProtocolOperation(t *testing.T) {
	b := newPQCallBackend(t, 20)
	from, registry := common.Address{1}, types.PQMigrationRegistryAddress()
	data := hexutil.Bytes(bytes.Repeat([]byte{0x42}, common.HashLength))
	args := CallArgs{Type: pqRPCType(types.PQCommitTxType), From: &from, To: &registry, Data: &data}
	block := rpc.BlockNumberOrHashWithNumber(rpc.PendingBlockNumber)
	gas, err := DoEstimateGas(context.Background(), b, args, block, b.RPCGasCap())
	if err != nil || gas != 320952 {
		t.Fatalf("migration commit gas = %d, error %v", gas, err)
	}
	slot := types.PQMigrationCommitSlot(from, common.BytesToHash(data))
	if b.state.GetState(registry, slot) != (common.Hash{}) || b.state.GetNonce(from) != 0 {
		t.Fatal("estimation persisted a commitment or sender nonce")
	}
	b.state.SetState(registry, slot, common.BigToHash(big.NewInt(21)))
	if _, err := DoEstimateGas(context.Background(), b, args, block, b.RPCGasCap()); !errors.Is(err, core.ErrMigrationDuplicate) {
		t.Fatalf("duplicate migration was simulated as an ordinary registry call: %v", err)
	}
	wrongTo := common.Address{2}
	args.To = &wrongTo
	if _, err := DoEstimateGas(context.Background(), b, args, block, b.RPCGasCap()); !errors.Is(err, types.ErrInvalidPQTx) {
		t.Fatalf("migration to wrong target accepted: %v", err)
	}
}

func TestPQMigrationRevealEstimateChecksProofAndMaturity(t *testing.T) {
	b := newPQCallBackend(t, 31)
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	source := crypto.PubkeyToAddress(key.PublicKey)
	destination, registry := common.Address{1}, types.PQMigrationRegistryAddress()
	proof, err := types.SignPQMigrationProof(b.config.ChainID, destination, common.Hash{9}, key)
	if err != nil {
		t.Fatal(err)
	}
	commitment, err := types.PQMigrationCommitment(destination, proof)
	if err != nil {
		t.Fatal(err)
	}
	slot := types.PQMigrationCommitSlot(destination, commitment)
	stored := common.BigToHash(big.NewInt(29)) // committed at 28, mature at 31
	b.state.SetState(registry, slot, stored)
	b.state.SetBalance(source, big.NewInt(1000))
	data := hexutil.Bytes(proof)
	args := CallArgs{Type: pqRPCType(types.PQRevealTxType), From: &destination, To: &registry, Data: &data}
	block := rpc.BlockNumberOrHashWithNumber(rpc.PendingBlockNumber)
	for _, tc := range []struct {
		height int64
		err    error
	}{
		{29, types.ErrMigrationRevealEarly},
		{30, core.ErrMigrationImmature},
		{31, nil},
		{39, nil},
		{40, types.ErrMigrationRevealEnd},
	} {
		b.header.Number = big.NewInt(tc.height)
		gas, err := DoEstimateGas(context.Background(), b, args, block, b.RPCGasCap())
		if tc.err != nil {
			if !errors.Is(err, tc.err) {
				t.Fatalf("height %d: error %v, want %v", tc.height, err, tc.err)
			}
			continue
		}
		base, intrinsicErr := core.IntrinsicGas(proof, false)
		want := base + types.PQIntrinsicGas + params.EcrecoverGas + 2*params.SstoreInitGasEIP2200 + params.SstoreCleanGasEIP2200
		if err != nil || intrinsicErr != nil || uint64(gas) != want {
			t.Fatalf("height %d: reveal gas %d, want %d, error %v", tc.height, gas, want, err)
		}
	}
	if b.state.GetBalance(source).Cmp(big.NewInt(1000)) != 0 || b.state.GetState(registry, slot) != stored ||
		b.state.GetState(registry, types.PQMigrationCompletedSlot(source)) != (common.Hash{}) {
		t.Fatal("migration gas search consumed or completed the real commitment")
	}
	b.header.Number = big.NewInt(31)
	bad := hexutil.Bytes(bytes.Clone(proof))
	bad[len(bad)-2] ^= 1
	args.Data = &bad
	if _, err := DoEstimateGas(context.Background(), b, args, block, b.RPCGasCap()); !errors.Is(err, types.ErrInvalidMigrationProof) {
		t.Fatalf("invalid ECDSA ownership proof was not rejected: %v", err)
	}
	args.Data = &data
	b.state.SetState(registry, slot, common.Hash{})
	if _, err := DoEstimateGas(context.Background(), b, args, block, b.RPCGasCap()); !errors.Is(err, core.ErrMigrationUncommitted) {
		t.Fatalf("missing commitment was not rejected: %v", err)
	}
}

func TestPQMigrationRecoveryEstimateChecksPermanentDestination(t *testing.T) {
	b := newPQCallBackend(t, 41)
	source, destination, registry := common.Address{1}, common.Address{2}, types.PQMigrationRegistryAddress()
	b.state.SetBalance(source, big.NewInt(500))
	b.state.SetState(registry, types.PQMigrationCompletedSlot(source), common.Hash{31: 1})
	b.state.SetState(registry, types.PQMigrationDestinationSlot(source), types.PQMigrationDestinationValue(destination))
	data := hexutil.Bytes(source.Bytes())
	args := CallArgs{Type: pqRPCType(types.PQRecoverTxType), From: &destination, To: &registry, Data: &data}
	block := rpc.BlockNumberOrHashWithNumber(rpc.PendingBlockNumber)
	gas, err := DoEstimateGas(context.Background(), b, args, block, b.RPCGasCap())
	base, intrinsicErr := core.IntrinsicGas(data, false)
	want := base + types.PQIntrinsicGas + 2*params.SloadGasEIP1884 + params.BalanceGasEIP1884
	if err != nil || intrinsicErr != nil || uint64(gas) != want {
		t.Fatalf("post-retirement recovery gas %d, want %d, error %v", gas, want, err)
	}
	if b.state.GetBalance(source).Cmp(big.NewInt(500)) != 0 {
		t.Fatal("recovery simulation moved the real balance")
	}
	wrong := common.Address{3}
	args.From = &wrong
	if _, err := DoEstimateGas(context.Background(), b, args, block, b.RPCGasCap()); !errors.Is(err, core.ErrMigrationDestination) {
		t.Fatalf("unbound recovery destination accepted: %v", err)
	}
}
