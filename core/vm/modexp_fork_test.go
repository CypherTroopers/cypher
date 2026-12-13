package vm

import (
	"bytes"
	"encoding/json"
	"math"
	"math/big"
	"os"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/params"
)

func TestModExpForkVectors(t *testing.T) {
	// Gas expectations from EIP-198 and EIP-2565. Both schedules produce
	// exactly the same bytes, including leading zeroes.
	want := map[string][2]uint64{
		"eip_example1": {13056, 1360}, "eip_example2": {13056, 1360},
		"nagydani-1-square": {204, 200}, "nagydani-1-qube": {204, 200}, "nagydani-1-pow0x10001": {3276, 341},
		"nagydani-2-square": {665, 200}, "nagydani-2-qube": {665, 200}, "nagydani-2-pow0x10001": {10649, 1365},
		"nagydani-3-square": {1894, 341}, "nagydani-3-qube": {1894, 341}, "nagydani-3-pow0x10001": {30310, 5461},
		"nagydani-4-square": {5580, 1365}, "nagydani-4-qube": {5580, 1365}, "nagydani-4-pow0x10001": {89292, 21845},
		"nagydani-5-square": {17868, 5461}, "nagydani-5-qube": {17868, 5461}, "nagydani-5-pow0x10001": {285900, 87381},
	}
	data, err := os.ReadFile("testdata/precompiles/modexp.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct{ Name, Input, Expected string }
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, v := range vectors {
		costs, ok := want[v.Name]
		if !ok {
			t.Fatalf("missing costs for %s", v.Name)
		}
		delete(want, v.Name)
		t.Run(v.Name, func(t *testing.T) {
			input, output := common.FromHex(v.Input), common.FromHex(v.Expected)
			for _, tc := range []struct {
				height int64
				cost   uint64
			}{
				{399999, costs[0]}, {400000, costs[1]}, {400001, costs[1]},
				{182530, costs[0]}, // Re-check the historical rules after running the new ones.
			} {
				env := NewEVM(Context{BlockNumber: big.NewInt(tc.height)}, nil, params.MainnetChainConfig, Config{})
				p, ok := env.precompile(common.HexToAddress("0x05"))
				if !ok || p.RequiredGas(input) != tc.cost {
					t.Fatalf("incorrect MODEXP price at height %d, want %d", tc.height, tc.cost)
				}
				got, left, err := RunPrecompiledContract(p, input, tc.cost)
				if err != nil || left != 0 || !bytes.Equal(got, output) {
					t.Fatalf("height %d: result %x gas left %d err %v", tc.height, got, left, err)
				}
				if _, _, err := RunPrecompiledContract(p, input, tc.cost-1); err != ErrOutOfGas {
					t.Fatalf("height %d: underfunded call returned %v", tc.height, err)
				}
			}
		})
	}
	if len(want) != 0 {
		t.Fatalf("absent MODEXP fixtures: %v", want)
	}
}

func TestModExpEIP2565Lengths(t *testing.T) {
	// 129 bytes require 17 limbs. The exponent head is 32 bytes long,
	// with 8 further bits counted for the 33rd byte.
	input := make([]byte, 96+129+33)
	input[31], input[63], input[95], input[96+129] = 129, 33, 1, 0x80
	if gas := modExpEIP2565.RequiredGas(input); gas != 17*17*(255+8)/3 {
		t.Fatalf("long exponent gas %d", gas)
	}
	if gas := modExpEIP2565.RequiredGas(nil); gas != 200 {
		t.Fatalf("empty call gas %d", gas)
	}
	if gas := modExpEIP2565.RequiredGas(bytes.Repeat([]byte{0xff}, 96)); gas != math.MaxUint64 {
		t.Fatalf("overflow gas %d", gas)
	}
}
