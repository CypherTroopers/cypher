package pqwallet

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/mldsa"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"testing"

	"github.com/cypherium/cypher/accounts/abi"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/state"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/params"
)

//go:embed compiled.json
var compiledWallet []byte

type contractArtifact struct {
	abi  abi.ABI
	code []byte
}

func loadContract(t *testing.T, name string) contractArtifact {
	t.Helper()
	var compiled struct {
		Contracts map[string]struct {
			ABI json.RawMessage `json:"abi"`
			Bin string          `json:"bin"`
		} `json:"contracts"`
	}
	if err := json.Unmarshal(compiledWallet, &compiled); err != nil {
		t.Fatal(err)
	}
	entry, ok := compiled.Contracts["contracts/pqwallet/wallet.sol:"+name]
	if !ok {
		t.Fatalf("artifact for %s is missing", name)
	}
	contractABI, err := abi.JSON(bytes.NewReader(entry.ABI))
	if err != nil {
		t.Fatal(err)
	}
	code, err := hex.DecodeString(entry.Bin)
	if err != nil || len(code) == 0 {
		t.Fatalf("invalid bytecode for %s: %v", name, err)
	}
	return contractArtifact{abi: contractABI, code: code}
}

func (c contractArtifact) pack(t *testing.T, method string, args ...interface{}) []byte {
	t.Helper()
	data, err := c.abi.Pack(method, args...)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func (c contractArtifact) unpack(t *testing.T, method string, data []byte, out interface{}) {
	t.Helper()
	if err := c.abi.Unpack(out, method, data); err != nil {
		t.Fatal(err)
	}
}

const walletTestGas = 8_000_000
const walletTestGasPrice = 2
const walletTestContext = "CPH-PQW-v1"

type walletChain struct {
	state       *state.StateDB
	config      params.ChainConfig
	relayer     *ecdsa.PrivateKey
	relayerAddr common.Address
	height      int64
}

func newWalletChain(t *testing.T) *walletChain {
	t.Helper()
	disk := rawdb.NewMemoryDatabase()
	t.Cleanup(func() { disk.Close() })
	s, err := state.New(common.Hash{}, state.NewDatabase(disk), nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	relayer := crypto.PubkeyToAddress(key.PublicKey)
	s.SetBalance(relayer, big.NewInt(10_000_000_000))
	config := *params.AllEthashProtocolChanges
	config.ChainID = big.NewInt(16166)
	config.PQBlock = big.NewInt(3)
	return &walletChain{s, config, key, relayer, 2}
}

func (c *walletChain) evm() *vm.EVM {
	ctx := vm.Context{
		CanTransfer: core.CanTransfer,
		Transfer:    core.Transfer,
		Origin:      c.relayerAddr,
		GasPrice:    big.NewInt(walletTestGasPrice),
		GasLimit:    walletTestGas,
		BlockNumber: big.NewInt(c.height),
		Time:        big.NewInt(1),
		Difficulty:  big.NewInt(1),
	}
	return vm.NewEVM(ctx, c.state, &c.config, vm.Config{})
}

func (c *walletChain) call(t *testing.T, address common.Address, data []byte) []byte {
	t.Helper()
	out, _, err := c.evm().StaticCall(vm.AccountRef(c.relayerAddr), address, data, walletTestGas)
	if err != nil {
		t.Fatalf("static call failed at height %d: %v", c.height, err)
	}
	return out
}

func (c *walletChain) send(t *testing.T, to *common.Address, value int64, data []byte) *core.ExecutionResult {
	t.Helper()
	nonce := c.state.GetNonce(c.relayerAddr)
	price := big.NewInt(walletTestGasPrice)
	var tx *types.Transaction
	if to == nil {
		tx = types.NewContractCreation(nonce, big.NewInt(value), walletTestGas, price, data)
	} else {
		tx = types.NewTransaction(nonce, *to, big.NewInt(value), walletTestGas, price, data)
	}
	signer := types.NewEIP155Signer(c.config.ChainID)
	signed, err := types.SignTx(tx, signer, c.relayer)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := signed.AsMessage(signer)
	if err != nil {
		t.Fatal(err)
	}
	result, err := core.ApplyMessage(c.evm(), msg, new(core.GasPool).AddGas(walletTestGas))
	if err != nil {
		t.Fatal(err)
	}
	c.state.Finalise(c.config.IsEIP158(big.NewInt(c.height)))
	return result
}

func requireSuccess(t *testing.T, result *core.ExecutionResult) {
	t.Helper()
	if result.Failed() {
		reason, _ := abi.UnpackRevert(result.Revert())
		t.Fatalf("transaction failed: %v %q", result.Err, reason)
	}
}

func requireRevert(t *testing.T, result *core.ExecutionResult, reason string) {
	t.Helper()
	got, err := abi.UnpackRevert(result.Revert())
	if result.Err != vm.ErrExecutionReverted || err != nil || got != reason {
		t.Fatalf("transaction result %v, reason %q (%v), want revert %q", result.Err, got, err, reason)
	}
}

func referenceDigest(chainID *big.Int, wallet common.Address, nonce uint64, to common.Address, value int64, data []byte) []byte {
	word := func(n *big.Int) []byte { return n.FillBytes(make([]byte, 32)) }
	return crypto.Keccak256(
		[]byte(walletTestContext), word(chainID), wallet.Bytes(), word(new(big.Int).SetUint64(nonce)),
		to.Bytes(), word(big.NewInt(value)), crypto.Keccak256(data),
	)
}

func TestPQWallet(t *testing.T) {
	chain := newWalletChain(t)
	factory := loadContract(t, "PQWalletFactory")
	wallet := loadContract(t, "PQWallet")
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	pub := key.PublicKey().Bytes()
	sign := func(digest []byte, context string) []byte {
		t.Helper()
		sig, err := key.SignDeterministic(digest, &mldsa.Options{Context: context})
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}

	factoryAddr := crypto.CreateAddress(chain.relayerAddr, 0)
	requireSuccess(t, chain.send(t, nil, 0, factory.code))
	badLength := factory.pack(t, "deploy", pub[:len(pub)-1], [32]byte{0xff})
	if result := chain.send(t, &factoryAddr, 0, badLength); !result.Failed() {
		t.Fatal("factory deployed a wallet with a truncated public key")
	}
	deploy := func(salt [32]byte) common.Address {
		t.Helper()
		compute := factory.pack(t, "computeAddress", pub, salt)
		var predicted common.Address
		factory.unpack(t, "computeAddress", chain.call(t, factoryAddr, compute), &predicted)
		initcode := append(bytes.Clone(wallet.code), wallet.pack(t, "", pub)...)
		if want := crypto.CreateAddress2(factoryAddr, salt, crypto.Keccak256(initcode)); predicted != want {
			t.Fatalf("factory predicted %s, want %s", predicted, want)
		}
		result := chain.send(t, &factoryAddr, 0, factory.pack(t, "deploy", pub, salt))
		requireSuccess(t, result)
		var address common.Address
		factory.unpack(t, "deploy", result.Return(), &address)
		if address != predicted || len(chain.state.GetCode(address)) == 0 {
			t.Fatalf("contract deployed at %s, want code at %s", address, predicted)
		}
		var storedKey []byte
		wallet.unpack(t, "publicKey", chain.call(t, address, wallet.pack(t, "publicKey")), &storedKey)
		if !bytes.Equal(storedKey, pub) {
			t.Fatal("deployed wallet has a different ML-DSA key")
		}
		return address
	}

	first, second := deploy([32]byte{1}), deploy([32]byte{2})
	funds := int64(900)
	requireSuccess(t, chain.send(t, &first, funds, nil))
	requireSuccess(t, chain.send(t, &second, funds, nil))
	to := common.HexToAddress("0xaabb01")
	const value = 250
	digest := referenceDigest(chain.config.ChainID, first, 0, to, value, nil)
	var fromContract [32]byte
	getDigest := wallet.pack(t, "executionDigest", big.NewInt(0), to, big.NewInt(value), []byte(nil))
	wallet.unpack(t, "executionDigest", chain.call(t, first, getDigest), &fromContract)
	if !bytes.Equal(digest, fromContract[:]) {
		t.Fatalf("signer digest %x differs from contract %x", digest, fromContract)
	}
	sig := sign(digest, walletTestContext)
	execute := func(to common.Address, value int64, data, signature []byte) []byte {
		return wallet.pack(t, "execute", to, big.NewInt(value), data, signature)
	}
	spend := execute(to, value, nil, sig)
	readNonce := func(t *testing.T, address common.Address) uint64 {
		t.Helper()
		var n *big.Int
		wallet.unpack(t, "nonce", chain.call(t, address, wallet.pack(t, "nonce")), &n)
		return n.Uint64()
	}
	requireRevert(t, chain.send(t, &first, 0, spend), "invalid ML-DSA signature")
	if readNonce(t, first) != 0 || chain.state.GetBalance(to).Sign() != 0 {
		t.Fatal("pre-fork execution changed wallet state")
	}
	verifier := common.HexToAddress("0xc0de")
	chain.state.SetCode(verifier, []byte{byte(vm.STOP)})
	requireRevert(t, chain.send(t, &first, 0, spend), "unexpected verifier bytecode")
	chain.state.SetCode(verifier, nil)

	chain.height = 3
	for _, tt := range []struct {
		name   string
		wallet common.Address
		input  []byte
		reason string
	}{
		{"wrong context", first, execute(to, value, nil, sign(digest, "another context")), "invalid ML-DSA signature"},
		{"wrong chain", first, execute(to, value, nil, sign(referenceDigest(big.NewInt(16167), first, 0, to, value, nil), walletTestContext)), "invalid ML-DSA signature"},
		{"different wallet", second, spend, "invalid ML-DSA signature"},
		{"changed destination", first, execute(common.HexToAddress("0xaabb02"), value, nil, sig), "invalid ML-DSA signature"},
		{"changed value", first, execute(to, value+1, nil, sig), "invalid ML-DSA signature"},
		{"changed call data", first, execute(to, value, []byte{1}, sig), "invalid ML-DSA signature"},
		{"short signature", first, execute(to, value, nil, sig[:len(sig)-1]), "invalid ML-DSA signature length"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			requireRevert(t, chain.send(t, &tt.wallet, 0, tt.input), tt.reason)
			if readNonce(t, tt.wallet) != 0 || chain.state.GetBalance(tt.wallet).Int64() != funds {
				t.Fatal("failed authorization changed wallet state")
			}
		})
	}

	before := new(big.Int).Set(chain.state.GetBalance(chain.relayerAddr))
	result := chain.send(t, &first, 0, spend)
	requireSuccess(t, result)
	fee := new(big.Int).Mul(new(big.Int).SetUint64(result.UsedGas), big.NewInt(walletTestGasPrice))
	if got := new(big.Int).Sub(before, chain.state.GetBalance(chain.relayerAddr)); got.Cmp(fee) != 0 {
		t.Fatalf("relayer paid %s, gas charge was %s", got, fee)
	}
	if chain.state.GetBalance(to).Int64() != value || chain.state.GetBalance(first).Int64() != funds-value || readNonce(t, first) != 1 {
		t.Fatal("authorized transfer did not update balances and nonce")
	}
	requireRevert(t, chain.send(t, &first, 0, spend), "invalid ML-DSA signature")
	if chain.state.GetBalance(to).Int64() != value || readNonce(t, first) != 1 {
		t.Fatal("replayed signature changed wallet state")
	}

	// A reverting destination must roll back both the signed transfer and nonce.
	blocked := common.HexToAddress("0xaabb03")
	chain.state.SetCode(blocked, []byte{byte(vm.PUSH1), 0, byte(vm.PUSH1), 0, byte(vm.REVERT)})
	failSig := sign(referenceDigest(chain.config.ChainID, first, 1, blocked, value, nil), walletTestContext)
	requireRevert(t, chain.send(t, &first, 0, execute(blocked, value, nil, failSig)), "wallet target call reverted")
	if chain.state.GetBalance(blocked).Sign() != 0 || chain.state.GetBalance(first).Int64() != funds-value || readNonce(t, first) != 1 {
		t.Fatal("reverting target changed wallet state")
	}

	// The destination observes the incremented nonce during the call.
	probe := common.HexToAddress("0xaabb04")
	selector := crypto.Keccak256([]byte("nonce()"))[:4]
	code := append([]byte{byte(vm.PUSH4)}, selector...)
	chain.state.SetCode(probe, append(code,
		byte(vm.PUSH1), 224, byte(vm.SHL), byte(vm.PUSH1), 0, byte(vm.MSTORE),
		byte(vm.PUSH1), 32, byte(vm.PUSH1), 0, byte(vm.PUSH1), 4, byte(vm.PUSH1), 0, byte(vm.CALLER), byte(vm.GAS), byte(vm.STATICCALL), byte(vm.POP),
		byte(vm.PUSH1), 32, byte(vm.PUSH1), 0, byte(vm.RETURN),
	))
	probeSig := sign(referenceDigest(chain.config.ChainID, first, 1, probe, 0, nil), walletTestContext)
	result = chain.send(t, &first, 0, execute(probe, 0, nil, probeSig))
	requireSuccess(t, result)
	var output []byte
	wallet.unpack(t, "execute", result.Return(), &output)
	if got := new(big.Int).SetBytes(output).Uint64(); got != 2 || readNonce(t, first) != 2 {
		t.Fatalf("destination observed nonce %d, want 2", got)
	}
}
