// Copyright 2019 The go-ethereum Authors
// This file is part of go-ethereum.
//
// go-ethereum is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// go-ethereum is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with go-ethereum. If not, see <http://www.gnu.org/licenses/>.

package main

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/cypherium/cypher/accounts/abi/bind"
	"github.com/cypherium/cypher/cmd/utils"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/common/hexutil"
	"github.com/cypherium/cypher/contracts/checkpointoracle"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/ethclient"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/rpc"
	signer "github.com/cypherium/cypher/signer/core"
	"gopkg.in/urfave/cli.v1"
)

// newClient creates a client with specified remote URL.
func newClient(ctx *cli.Context) *ethclient.Client {
	client, err := ethclient.Dial(ctx.GlobalString(nodeURLFlag.Name))
	if err != nil {
		utils.Fatalf("Failed to connect to Ethereum node: %v", err)
	}
	return client
}

// newRPCClient creates a rpc client with specified node URL.
func newRPCClient(url string) *rpc.Client {
	client, err := rpc.Dial(url)
	if err != nil {
		utils.Fatalf("Failed to connect to Ethereum node: %v", err)
	}
	return client
}

// getContractAddr retrieves the register contract address through
// rpc request.
func getContractAddr(client *rpc.Client) common.Address {
	var addr string
	if err := client.Call(&addr, "les_getCheckpointContractAddress"); err != nil {
		utils.Fatalf("Failed to fetch checkpoint oracle address: %v", err)
	}
	return common.HexToAddress(addr)
}

// getCheckpoint retrieves the specified checkpoint or the latest one
// through rpc request.
func getCheckpoint(ctx *cli.Context, client *rpc.Client) *params.TrustedCheckpoint {
	var checkpoint *params.TrustedCheckpoint

	if ctx.GlobalIsSet(indexFlag.Name) {
		var result [3]string
		index := uint64(ctx.GlobalInt64(indexFlag.Name))
		if err := client.Call(&result, "les_getCheckpoint", index); err != nil {
			utils.Fatalf("Failed to get local checkpoint %v, please ensure the les API is exposed", err)
		}
		checkpoint = &params.TrustedCheckpoint{
			SectionIndex: index,
			SectionHead:  common.HexToHash(result[0]),
			CHTRoot:      common.HexToHash(result[1]),
			BloomRoot:    common.HexToHash(result[2]),
		}
	} else {
		var result [4]string
		err := client.Call(&result, "les_latestCheckpoint")
		if err != nil {
			utils.Fatalf("Failed to get local checkpoint %v, please ensure the les API is exposed", err)
		}
		index, err := strconv.ParseUint(result[0], 0, 64)
		if err != nil {
			utils.Fatalf("Failed to parse checkpoint index %v", err)
		}
		checkpoint = &params.TrustedCheckpoint{
			SectionIndex: index,
			SectionHead:  common.HexToHash(result[1]),
			CHTRoot:      common.HexToHash(result[2]),
			BloomRoot:    common.HexToHash(result[3]),
		}
	}
	return checkpoint
}

// newContract creates a registrar contract instance with specified
// contract address or the default contracts for mainnet or testnet.
func newContract(client *rpc.Client) (common.Address, *checkpointoracle.CheckpointOracle) {
	addr := getContractAddr(client)
	if addr == (common.Address{}) {
		utils.Fatalf("No specified registrar contract address")
	}
	contract, err := checkpointoracle.NewCheckpointOracle(addr, ethclient.NewClient(client))
	if err != nil {
		utils.Fatalf("Failed to setup registrar contract %s: %v", addr, err)
	}
	return addr, contract
}

// newClefSigner requests a signature from Clef and checks the signed bytes
// against the requested transaction and the connected chain before broadcast.
func newClefSigner(ctx *cli.Context, node *ethclient.Client) *bind.TransactOpts {
	address := ctx.String(signerFlag.Name)
	if !common.IsHexAddress(address) {
		utils.Fatalf("Invalid signer address %q", address)
	}
	from := common.HexToAddress(address)
	endpoint := ctx.String(clefURLFlag.Name)
	return &bind.TransactOpts{From: from, Signer: func(_ types.Signer, account common.Address, tx *types.Transaction) (*types.Transaction, error) {
		if account != from {
			return nil, fmt.Errorf("unauthorized signing account %s", account)
		}
		query, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		id, err := node.ChainID(query)
		if err != nil {
			return nil, err
		}
		client, err := rpc.Dial(endpoint)
		if err != nil {
			return nil, err
		}
		defer client.Close()
		data := hexutil.Bytes(tx.Data())
		args := &signer.SendTxArgs{
			From:     common.NewMixedcaseAddress(from),
			Gas:      hexutil.Uint64(tx.Gas()),
			Nonce:    hexutil.Uint64(tx.Nonce()),
			GasPrice: hexutil.Big(*tx.GasPrice()),
			Value:    hexutil.Big(*tx.Value()),
			Data:     &data,
		}
		if to := tx.To(); to != nil {
			a := common.NewMixedcaseAddress(*to)
			args.To = &a
		}
		var response struct {
			Raw hexutil.Bytes `json:"raw"`
		}
		if err := client.Call(&response, "account_signTransaction", args); err != nil {
			return nil, err
		}
		var signed types.Transaction
		if err := signed.UnmarshalBinary(response.Raw); err != nil {
			return nil, err
		}
		signing := types.NewEIP155Signer(id)
		got, err := types.Sender(signing, &signed)
		if err != nil || got != from || signing.Hash(&signed) != signing.Hash(tx) {
			return nil, fmt.Errorf("Clef signature, chain ID or transaction mismatch")
		}
		return &signed, nil
	}}
}
