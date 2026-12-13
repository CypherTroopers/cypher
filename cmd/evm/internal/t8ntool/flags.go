// Copyright 2020 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package t8ntool

import (
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"

	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/params"
	"gopkg.in/urfave/cli.v1"
)

var forkNames = []string{"Frontier", "Homestead", "EIP150", "EIP158", "Byzantium", "Constantinople", "ConstantinopleFix", "Istanbul", "Berlin", "London", "Shanghai", "Cancun", "Prague", "Osaka"}

// GetChainConfig builds an independent configuration for each vector. The
// transition tool overrides ChainID, so it must never mutate node defaults.
func GetChainConfig(spec string) (*params.ChainConfig, []int, error) {
	parts := strings.Split(spec, "+")
	name := parts[0]
	if name == "Petersburg" {
		name = "ConstantinopleFix"
	}
	index := slices.Index(forkNames, name)
	if index < 0 {
		return nil, nil, fmt.Errorf("unsupported fork %q", name)
	}
	active := func(fork string) *big.Int {
		if i := slices.Index(forkNames, fork); i >= 0 && i <= index {
			return new(big.Int)
		}
		return nil
	}
	c := &params.ChainConfig{
		ChainID:             big.NewInt(1),
		HomesteadBlock:      active("Homestead"),
		EIP150Block:         active("EIP150"),
		EIP155Block:         active("EIP158"),
		EIP158Block:         active("EIP158"),
		ByzantiumBlock:      active("Byzantium"),
		ConstantinopleBlock: active("Constantinople"),
		PetersburgBlock:     active("ConstantinopleFix"),
		IstanbulBlock:       active("Istanbul"),
		EIP2565Block:        active("Berlin"),
		BerlinBlock:         active("Berlin"),
		LondonBlock:         active("London"),
		ShanghaiBlock:       active("Shanghai"),
		CancunBlock:         active("Cancun"),
		PragueBlock:         active("Prague"),
		OsakaBlock:          active("Osaka"),
	}
	// A nil PetersburgBlock inherits ConstantinopleBlock. Keep EIP-1283
	// enabled throughout a Constantinople-only vector.
	if name == "Constantinople" {
		c.PetersburgBlock = new(big.Int).Lsh(big.NewInt(1), 64)
	}
	var eips []int
	for _, s := range parts[1:] {
		n, err := strconv.Atoi(s)
		if err != nil || !vm.ValidEip(n) {
			return nil, nil, fmt.Errorf("invalid EIP %q", s)
		}
		eips = append(eips, n)
	}
	return c, eips, nil
}

var (
	TraceFlag = cli.BoolFlag{
		Name:  "trace",
		Usage: "Output full trace logs to files <txhash>.jsonl",
	}
	TraceDisableMemoryFlag = cli.BoolFlag{
		Name:  "trace.nomemory",
		Usage: "Disable full memory dump in traces",
	}
	TraceDisableStackFlag = cli.BoolFlag{
		Name:  "trace.nostack",
		Usage: "Disable stack output in traces",
	}
	TraceDisableReturnDataFlag = cli.BoolFlag{
		Name:  "trace.noreturndata",
		Usage: "Disable return data output in traces",
	}
	OutputBasedir = cli.StringFlag{
		Name:  "output.basedir",
		Usage: "Specifies where output files are placed. Will be created if it does not exist.",
		Value: "",
	}
	OutputAllocFlag = cli.StringFlag{
		Name: "output.alloc",
		Usage: "Determines where to put the `alloc` of the post-state.\n" +
			"\t`stdout` - into the stdout output\n" +
			"\t`stderr` - into the stderr output\n" +
			"\t<file> - into the file <file> ",
		Value: "alloc.json",
	}
	OutputResultFlag = cli.StringFlag{
		Name: "output.result",
		Usage: "Determines where to put the `result` (stateroot, txroot etc) of the post-state.\n" +
			"\t`stdout` - into the stdout output\n" +
			"\t`stderr` - into the stderr output\n" +
			"\t<file> - into the file <file> ",
		Value: "result.json",
	}
	InputAllocFlag = cli.StringFlag{
		Name:  "input.alloc",
		Usage: "`stdin` or file name of where to find the prestate alloc to use.",
		Value: "alloc.json",
	}
	InputEnvFlag = cli.StringFlag{
		Name:  "input.env",
		Usage: "`stdin` or file name of where to find the prestate env to use.",
		Value: "env.json",
	}
	InputTxsFlag = cli.StringFlag{
		Name:  "input.txs",
		Usage: "`stdin` or file name of where to find the transactions to apply.",
		Value: "txs.json",
	}
	RewardFlag = cli.Int64Flag{
		Name:  "state.reward",
		Usage: "Mining reward. Set to -1 to disable",
		Value: 0,
	}
	ChainIDFlag = cli.Int64Flag{
		Name:  "state.chainid",
		Usage: "ChainID to use",
		Value: 1,
	}
	ForknameFlag = cli.StringFlag{
		Name: "state.fork",
		Usage: fmt.Sprintf("Name of ruleset to use."+
			"\n\tAvailable forknames:"+
			"\n\t    %v"+
			"\n\tAvailable extra eips:"+
			"\n\t    %v"+
			"\n\tSyntax <forkname>(+ExtraEip)",
			strings.Join(forkNames, "\n\t    "),
			strings.Join(vm.ActivateableEips(), ", ")),
		Value: "Istanbul",
	}
	VerbosityFlag = cli.IntFlag{
		Name:  "verbosity",
		Usage: "sets the verbosity level",
		Value: 3,
	}
)
