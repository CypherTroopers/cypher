package vm

import (
	"bytes"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"reflect"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/state"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/params"
)

func mldsaInput(context, publicKey, signature, message []byte) []byte {
	input := []byte{0x02, byte(len(context))}
	input = append(input, context...)
	input = append(input, publicKey...)
	input = append(input, signature...)
	return append(input, message...)
}

func signedMLDSAInput(t testing.TB, context, message []byte) []byte {
	t.Helper()
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), make([]byte, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	signature, err := key.SignDeterministic(message, &mldsa.Options{Context: string(context)})
	if err != nil {
		t.Fatal(err)
	}
	return mldsaInput(context, key.PublicKey().Bytes(), signature, message)
}

func checkMLDSAResult(t testing.TB, got []byte, valid bool) {
	t.Helper()
	want := make([]byte, 32)
	if valid {
		want[31] = 1
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("returned %x, want %x", got, want)
	}
}

func TestMLDSAVerify(t *testing.T) {
	for _, tt := range []struct {
		name        string
		context     []byte
		message     []byte
		changeIndex int
	}{
		{name: "empty context and message", changeIndex: 2 + 1312 + 13},
		{name: "binary context and max message", context: bytes.Repeat([]byte{0xff}, 255), message: make([]byte, 4096), changeIndex: 2},
		{name: "changed message", context: []byte("CPH-PQW-v1"), message: []byte("hello"), changeIndex: 2 + len("CPH-PQW-v1") + 1312 + 2420},
	} {
		t.Run(tt.name, func(t *testing.T) {
			input := signedMLDSAInput(t, tt.context, tt.message)
			before := bytes.Clone(input)
			contract := &mldsaVerify{}
			got, err := contract.Run(input)
			if err != nil {
				t.Fatal(err)
			}
			checkMLDSAResult(t, got, true)
			if !bytes.Equal(input, before) {
				t.Fatal("verification modified its input")
			}
			input[tt.changeIndex] ^= 1
			got, err = contract.Run(input)
			if err != nil {
				t.Fatal(err)
			}
			checkMLDSAResult(t, got, false)
		})
	}
}

func TestMLDSAVerifyInvalidInput(t *testing.T) {
	fixed := mldsaInput(nil, make([]byte, 1312), make([]byte, 2420), nil)
	badID := bytes.Clone(fixed)
	badID[0] = 0x03
	badContext := bytes.Clone(fixed)
	badContext[1] = 255
	for _, tt := range []struct {
		name  string
		input []byte
	}{
		{name: "empty"},
		{name: "short header", input: fixed[:1]},
		{name: "short signature", input: fixed[:len(fixed)-1]},
		{name: "unknown parameter", input: badID},
		{name: "truncated context or signature", input: badContext},
		{name: "oversized message", input: append(bytes.Clone(fixed), make([]byte, 4097)...)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := (&mldsaVerify{}).Run(tt.input)
			if got != nil || !errors.Is(err, errMLDSAInvalidInput) {
				t.Fatalf("Run() = %x, %v, want invalid input error and no output", got, err)
			}
		})
	}
}

func TestMLDSAVerifyGas(t *testing.T) {
	fixed := mldsaInput([]byte("context"), make([]byte, 1312), make([]byte, 2420), nil)
	contract := &mldsaVerify{}
	for _, tt := range []struct {
		input []byte
		gas   uint64
	}{
		{nil, 24000},
		{fixed[:1], 24000},
		{fixed[:len(fixed)-1], 24000},
		{fixed, 24000},
		{append(bytes.Clone(fixed), make([]byte, 1)...), 24012},
		{append(bytes.Clone(fixed), make([]byte, 32)...), 24012},
		{append(bytes.Clone(fixed), make([]byte, 33)...), 24024},
		{append(bytes.Clone(fixed), make([]byte, 4096)...), 25536},
		{append(bytes.Clone(fixed), make([]byte, 4097)...), 25548},
	} {
		if got := contract.RequiredGas(tt.input); got != tt.gas {
			t.Errorf("RequiredGas(%d bytes) = %d, want %d", len(tt.input), got, tt.gas)
		}
	}
}

func TestMLDSAVerifyACVP(t *testing.T) {
	data, err := os.ReadFile("testdata/mldsa44_sigver.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Tests []struct {
			ID        int    `json:"tcId"`
			PublicKey string `json:"pk"`
			Signature string `json:"signature"`
			Context   string `json:"context"`
			Message   string `json:"message"`
			Valid     bool   `json:"testPassed"`
		} `json:"tests"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Tests) != 15 {
		t.Fatalf("loaded %d vectors, want 15 for ACVP group 1", len(vectors.Tests))
	}
	for _, vector := range vectors.Tests {
		t.Run(fmt.Sprint(vector.ID), func(t *testing.T) {
			decode := func(s string) []byte {
				data, err := hex.DecodeString(s)
				if err != nil {
					t.Fatal(err)
				}
				return data
			}
			context, key, signature, message := decode(vector.Context), decode(vector.PublicKey), decode(vector.Signature), decode(vector.Message)
			got, err := (&mldsaVerify{}).Run(mldsaInput(context, key, signature, message))
			if len(message) > params.MLDSAVerifyMaxMsgLen {
				if got != nil || !errors.Is(err, errMLDSAInvalidInput) {
					t.Fatalf("oversized ACVP message returned %x, %v", got, err)
				}
				pk, keyErr := mldsa.NewPublicKey(mldsa.MLDSA44(), key)
				if keyErr != nil {
					t.Fatal(keyErr)
				}
				verifyErr := mldsa.Verify(pk, message, signature, &mldsa.Options{Context: string(context)})
				if (verifyErr == nil) != vector.Valid {
					t.Fatalf("oversized ACVP vector has verification error %v, want valid=%t", verifyErr, vector.Valid)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			checkMLDSAResult(t, got, vector.Valid)
		})
	}
}

func TestMLDSAPrecompileFork(t *testing.T) {
	address := common.HexToAddress("0xc0de")
	if len(PrecompiledContractsIstanbul) != 9 || len(PrecompiledContractsPQ) != 10 {
		t.Fatal("unexpected Istanbul or PQ precompile count")
	}
	for address, contract := range PrecompiledContractsIstanbul {
		if reflect.TypeOf(PrecompiledContractsPQ[address]) != reflect.TypeOf(contract) {
			t.Errorf("PQ fork changes the Istanbul precompile at %v", address)
		}
	}
	input := signedMLDSAInput(t, []byte("CPH-PQW-v1"), []byte("message"))
	const cost = 24012
	for _, tt := range []struct {
		name    string
		fork    *big.Int
		height  int64
		static  bool
		active  bool
		input   []byte
		gas     uint64
		wantErr error
	}{
		{name: "mainnet default", height: 450000, input: input, gas: cost},
		{name: "before fork", fork: big.NewInt(450000), height: 449999, input: input, gas: cost},
		{name: "at fork", fork: big.NewInt(450000), height: 450000, active: true, input: input, gas: cost + 1},
		{name: "static call after fork", fork: big.NewInt(450000), height: 450001, static: true, active: true, input: input, gas: cost},
		{name: "out of gas", fork: big.NewInt(450000), height: 450000, active: true, input: input, gas: cost - 1, wantErr: ErrOutOfGas},
		{name: "malformed call burns gas", fork: big.NewInt(450000), height: 450000, active: true, input: input[:1], gas: cost + 1, wantErr: errMLDSAInvalidInput},
	} {
		t.Run(tt.name, func(t *testing.T) {
			config := *params.MainnetChainConfig
			config.PQBlock = tt.fork
			disk := rawdb.NewMemoryDatabase()
			defer disk.Close()
			db, err := state.New(common.Hash{}, state.NewDatabase(disk), nil)
			if err != nil {
				t.Fatal(err)
			}
			ctx := Context{BlockNumber: big.NewInt(tt.height), Transfer: func(StateDB, common.Address, common.Address, *big.Int) {}}
			evm := NewEVM(ctx, db, &config, Config{})
			if evm.IsPrecompile(address) != tt.active || !evm.IsPrecompile(common.HexToAddress("0x09")) {
				t.Fatal("unexpected active EVM precompile set")
			}
			caller := AccountRef(common.HexToAddress("0xff"))
			var got []byte
			var remaining uint64
			if tt.static {
				got, remaining, err = evm.StaticCall(caller, address, tt.input, tt.gas)
			} else {
				got, remaining, err = evm.Call(caller, address, tt.input, tt.gas, new(big.Int))
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("execution error = %v, want %v", err, tt.wantErr)
			}
			switch {
			case tt.wantErr != nil:
				if got != nil || remaining != 0 {
					t.Fatalf("failed call returned %x and %d gas", got, remaining)
				}
			case tt.active:
				checkMLDSAResult(t, got, true)
				if remaining != tt.gas-cost {
					t.Fatalf("remaining gas = %d, want %d", remaining, tt.gas-cost)
				}
			default:
				if len(got) != 0 || remaining != tt.gas {
					t.Fatalf("pre-fork call returned %x and %d gas", got, remaining)
				}
			}
		})
	}
}

func TestPQRetireLegacyPrecompiles(t *testing.T) {
	config := *params.MainnetChainConfig
	config.PQBlock = big.NewInt(449998)
	config.PQRetireLegacyBlock = big.NewInt(450000)
	disk := rawdb.NewMemoryDatabase()
	defer disk.Close()
	db, err := state.New(common.Hash{}, state.NewDatabase(disk), nil)
	if err != nil {
		t.Fatal(err)
	}
	var ctx = Context{Transfer: func(StateDB, common.Address, common.Address, *big.Int) {}}
	ctx.BlockNumber = big.NewInt(449999)
	historical := NewEVM(ctx, db, &config, Config{})
	ctx.BlockNumber = big.NewInt(450000)
	retired := NewEVM(ctx, db, &config, Config{})
	caller := AccountRef(common.Address{19: 0xff})
	for _, id := range []byte{1, 6, 7, 8} {
		addr := common.Address{19: id}
		_, _, err := historical.StaticCall(caller, addr, nil, 100000)
		if err != nil {
			t.Fatalf("historical call to %d failed: %v", id, err)
		}
		output, gas, err := retired.Call(caller, addr, nil, 100000, new(big.Int))
		if !errors.Is(err, errLegacyPrecompileRetired) || len(output) != 0 || gas != 0 {
			t.Fatalf("retired precompile %d returned %x, gas %d, error %v", id, output, gas, err)
		}
		if _, _, err := retired.StaticCall(caller, addr, nil, 100000); !errors.Is(err, errLegacyPrecompileRetired) {
			t.Fatalf("retired precompile %d accepted a static call: %v", id, err)
		}
	}
	address := common.HexToAddress("0xc0de")
	input := signedMLDSAInput(t, []byte("CPH-PQW-v1"), []byte("message"))
	valid, _, err := retired.StaticCall(caller, address, input, 100000)
	if err != nil {
		t.Fatalf("ML-DSA verification after retirement: %v", err)
	}
	checkMLDSAResult(t, valid, true)
}

func FuzzMLDSAVerifyInput(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x02, 0xff})
	f.Add(signedMLDSAInput(f, []byte("context"), []byte("message")))
	f.Fuzz(func(t *testing.T, input []byte) {
		contract := &mldsaVerify{}
		wantGas := params.MLDSAVerifyBaseGas
		if len(input) >= 2 {
			if messageLen := len(input) - 3734 - int(input[1]); messageLen > 0 {
				words := uint64(messageLen / 32)
				if messageLen%32 != 0 {
					words++
				}
				wantGas += words * params.MLDSAVerifyPerWordGas
			}
		}
		if got := contract.RequiredGas(input); got != wantGas {
			t.Fatalf("gas = %d, want %d", got, wantGas)
		}
		got, err := contract.Run(input)
		if err != nil {
			if got != nil || !errors.Is(err, errMLDSAInvalidInput) {
				t.Fatalf("malformed input returned %x, %v", got, err)
			}
			return
		}
		if len(got) != 32 || got[31] > 1 {
			t.Fatalf("bad verification result %x", got)
		}
		checkMLDSAResult(t, got, got[31] == 1)
	})
}

func BenchmarkMLDSAVerify44(b *testing.B) {
	walletContext := []byte("CPH-PQW-v1")
	maxContext := bytes.Repeat([]byte{0xff}, 255)
	for _, tt := range []struct {
		name        string
		context     []byte
		messageSize int
		tamper      bool
		wantErr     error
	}{
		{name: "empty-message"},
		{name: "wallet-32", context: walletContext, messageSize: 32},
		{name: "max-message", context: walletContext, messageSize: 4096},
		{name: "max-message-and-context", context: maxContext, messageSize: 4096},
		{name: "max-message-and-context-invalid", context: maxContext, messageSize: 4096, tamper: true},
		{name: "oversized-message", context: maxContext, messageSize: 4097, wantErr: errMLDSAInvalidInput},
	} {
		b.Run(tt.name, func(b *testing.B) {
			input := signedMLDSAInput(b, tt.context, make([]byte, tt.messageSize))
			if tt.tamper {
				// Changing just the message preserves the encoded signature and exercises verification.
				input[len(input)-1] ^= 1
			}
			contract := &mldsaVerify{}
			got, err := contract.Run(input)
			if !errors.Is(err, tt.wantErr) {
				b.Fatalf("verification error = %v, want %v", err, tt.wantErr)
			}
			if tt.wantErr == nil {
				checkMLDSAResult(b, got, !tt.tamper)
			}
			b.ReportAllocs()
			for b.Loop() {
				contract.Run(input)
			}
		})
	}
}

func BenchmarkEcrecover(b *testing.B) {
	key, err := crypto.ToECDSA(common.LeftPadBytes([]byte{1}, 32))
	if err != nil {
		b.Fatal(err)
	}
	hash := crypto.Keccak256([]byte("precompile benchmark"))
	sig, err := crypto.Sign(hash, key)
	if err != nil {
		b.Fatal(err)
	}
	input := make([]byte, 128)
	copy(input[:32], hash)
	input[63] = sig[64] + 27
	copy(input[64:], sig[:64])

	contract := &ecrecover{}
	got, err := contract.Run(input)
	want := common.BytesToHash(crypto.PubkeyToAddress(key.PublicKey).Bytes())
	if err != nil || !bytes.Equal(got, want[:]) {
		b.Fatalf("ecrecover returned %x, %v, want %x", got, err, want)
	}
	b.ReportAllocs()
	for b.Loop() {
		contract.Run(input)
	}
}
