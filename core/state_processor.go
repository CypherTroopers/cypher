// Copyright 2015 The go-ethereum Authors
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

package core

import (
	"fmt"
	"math/big"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/consensus"
	"github.com/cypherium/cypher/consensus/misc"
	"github.com/cypherium/cypher/core/state"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/log"
	"github.com/cypherium/cypher/params"

	ethcommon "github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/misc/eip4844"
	ethcore "github.com/ethereum/go-ethereum/core"
	eth "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto/kzg4844"
	ethparams "github.com/ethereum/go-ethereum/params"
)

// StateProcessor is a basic Processor, which takes care of transitioning
// state from one point to another.
//
// StateProcessor implements Processor.
type StateProcessor struct {
	config *params.ChainConfig // Chain configuration options
	bc     *BlockChain         // Canonical block chain
	engine consensus.Engine    // Consensus engine used for block rewards
}

// NewStateProcessor initialises a new StateProcessor.
func NewStateProcessor(config *params.ChainConfig, bc *BlockChain, engine consensus.Engine) *StateProcessor {
	return &StateProcessor{
		config: config,
		bc:     bc,
		engine: engine,
	}
}

// Process processes the state changes according to the Ethereum rules by running
// the transaction messages using the statedb and applying any rewards to both
// the processor (coinbase) and any included uncles.
//
// Process returns the receipts and logs accumulated during the process and
// returns the amount of gas that was used in the process. If any of the
// transactions failed to execute due to insufficient gas it will return an error.
func (p *StateProcessor) Process(block *types.Block, statedb *state.StateDB, cfg vm.Config) (types.Receipts, []*types.Log, uint64, error) {
	var (
		receipts types.Receipts
		usedGas  = new(uint64)
		header   = block.Header()
		allLogs  []*types.Log
		gp       = new(GasPool).AddGas(block.GasLimit())
	)
	// Mutate the block and state according to any hard-fork specs
	if p.config.DAOForkSupport && p.config.DAOForkBlock != nil && p.config.DAOForkBlock.Cmp(block.Number()) == 0 {
		misc.ApplyDAOHardFork(statedb)
	}
	if err := ValidateExecutionBody(p.config, block); err != nil {
		return nil, nil, 0, err
	}
	PrepareExecutionState(p.config, header, statedb)
	var totalGas uint64

	// Iterate over and process the individual transactions
	for i, tx := range block.Transactions() {
		statedb.Prepare(tx.Hash(), block.Hash(), i)
		receipt, err := ApplyTransaction(p.config, p.bc, nil, gp, statedb, header, tx, usedGas, cfg)
		if err != nil {
			return nil, nil, 0, err
		}
		receipts = append(receipts, receipt)
		allLogs = append(allLogs, receipt.Logs...)
		totalGas += receipt.GasUsed * tx.EffectiveGasPrice(header.BaseFee).Uint64()

	}
	// Finalize the block, applying any consensus engine specific extras (e.g. block rewards)
	p.engine.Finalize(p.bc, header, statedb, block.Transactions(), block.Uncles(), totalGas)

	return receipts, allLogs, *usedGas, nil
}

// ApplyTransaction attempts to apply a transaction to the given state database
// and uses the input parameters for its environment. It returns the receipt
// for the transaction, gas used and an error if the transaction failed,
// indicating the block was invalid.
func ApplyTransaction(config *params.ChainConfig, bc ChainContext, author *common.Address, gp *GasPool, statedb *state.StateDB, header *types.Header, tx *types.Transaction, usedGas *uint64, cfg vm.Config) (*types.Receipt, error) {
	if err := validateEnvelope(config, header.Number, tx); err != nil {
		return nil, err
	}
	msg, err := tx.AsMessage(types.MakeSignerAutoJudgement(config, header.Number, tx.V()))
	if err != nil {
		return nil, err
	}
	log.Info("ApplyTransaction", "msg.from", msg.From(), "msg.To()", msg.To())
	// Create a new context to be used in the EVM environment
	context := NewEVMContext(msg, header, bc, author)
	context.BlobBaseFee = header.BlobFee(config)
	// Create a new environment which holds all relevant information
	// about the transaction and calling mechanisms.
	vmenv := vm.NewEVM(context, statedb, config, cfg)
	// Apply the transaction to the current state (included in the env)
	result, err := ApplyMessage(vmenv, msg, gp)
	if err != nil {
		return nil, err
	}
	// Update the state with pending changes
	var root []byte
	if config.IsByzantium(header.Number) {
		statedb.Finalise(true)
	} else {
		root = statedb.IntermediateRoot(config.IsEIP158(header.Number)).Bytes()
	}
	*usedGas += result.UsedGas

	// Create a new receipt for the transaction, storing the intermediate root and gas used by the tx
	// based on the eip phase, we're passing whether the root touch-delete accounts.
	receipt := types.NewReceipt(root, result.Failed(), *usedGas)
	receipt.Type = tx.Type()
	receipt.TxHash = tx.Hash()
	receipt.GasUsed = result.UsedGas
	// if the transaction created a contract, store the creation address in the receipt.
	if msg.To() == nil {
		receipt.ContractAddress = crypto.CreateAddress(vmenv.Context.Origin, tx.Nonce())
	}
	// Set the receipt logs and create a bloom for filtering
	receipt.Logs = statedb.GetLogs(tx.Hash())
	receipt.Bloom = types.CreateBloom(types.Receipts{receipt})
	receipt.BlockHash = statedb.BlockHash()
	receipt.BlockNumber = header.Number
	receipt.TransactionIndex = uint(statedb.TxIndex())
	return receipt, err
}

// PrepareExecutionState must run once before any transaction, including on
// empty key-carrying transaction blocks. The system call consumes no block gas.
func PrepareExecutionState(c *params.ChainConfig, h *types.Header, db *state.StateDB) {
	if !c.IsPrague(h.Number) || h.Number.Sign() == 0 {
		return
	}
	if h.Number.Cmp(c.PragueBlock) == 0 {
		addr := common.Address(ethparams.HistoryStorageAddress)
		db.SetNonce(addr, 1)
		db.SetCode(addr, ethparams.HistoryStorageCode)
		db.Finalise(true)
	}
	ctx := vm.Context{BlockNumber: h.Number, Time: new(big.Int).SetUint64(h.Time), Difficulty: h.Difficulty,
		GasLimit: h.GasLimit, GasPrice: new(big.Int), BaseFee: h.BaseFee, BlobBaseFee: h.BlobFee(c), Coinbase: h.Coinbase}
	evm := vm.NewEVM(ctx, db, c, vm.Config{})
	ethcore.ProcessParentBlockHash(ethcommon.Hash(h.ParentHash), evm.Execution, nil)
}

func validateEnvelope(c *params.ChainConfig, n *big.Int, tx *types.Transaction) error {
	switch tx.Type() {
	case eth.LegacyTxType:
		return nil
	case eth.AccessListTxType:
		if c.IsBerlin(n) {
			return nil
		}
	case eth.DynamicFeeTxType:
		if c.IsLondon(n) {
			return nil
		}
	case eth.SetCodeTxType:
		if c.IsPrague(n) {
			return ethcore.CheckSetCodeTx(tx.Typed().To(), tx.Typed().SetCodeAuthorizations())
		}
	case eth.BlobTxType:
		if c.IsBlob(n) {
			return validateBlobs(c, n, tx.Typed())
		}
	}
	return ethcore.ErrTxTypeNotSupported
}

// Cypherium has no beacon data availability layer. Validators receive the
// complete sidecar in the block and verify it against signed versioned hashes.
func validateBlobs(c *params.ChainConfig, n *big.Int, tx *eth.Transaction) error {
	side := tx.BlobTxSidecar()
	count := len(tx.BlobHashes())
	if count == 0 || count > eip4844.MaxBlobsPerBlock(c.ExecutionConfig(n), 0) || side == nil ||
		len(side.Blobs) != count || len(side.Commitments) != count {
		return fmt.Errorf("invalid blob sidecar length")
	}
	if err := side.ValidateBlobCommitmentHashes(tx.BlobHashes()); err != nil {
		return err
	}
	if c.IsOsaka(n) {
		if count > ethparams.BlobTxMaxBlobs || side.Version != eth.BlobSidecarVersion1 || len(side.Proofs) != count*kzg4844.CellProofsPerBlob {
			return fmt.Errorf("invalid Osaka cell proofs")
		}
		return kzg4844.VerifyCellProofs(side.Blobs, side.Commitments, side.Proofs)
	}
	if side.Version != eth.BlobSidecarVersion0 || len(side.Proofs) != count {
		return fmt.Errorf("invalid Cancun blob proofs")
	}
	for i := range side.Blobs {
		if err := kzg4844.VerifyBlobProof(&side.Blobs[i], side.Commitments[i], side.Proofs[i]); err != nil {
			return err
		}
	}
	return nil
}

func ValidateExecutionBody(c *params.ChainConfig, b *types.Block) error {
	n := b.Number()
	if c.IsOsaka(n) && b.Size() > ethparams.MaxBlockSize {
		return fmt.Errorf("block exceeds EIP-7934 size limit")
	}
	h := b.Header()
	if !c.IsBlob(n) {
		if h.BlobGasUsed != nil || h.ExcessBlobGas != nil {
			return fmt.Errorf("blob fields while blob transactions are disabled")
		}
		for _, tx := range b.Transactions() {
			if tx.Type() == eth.BlobTxType {
				return ethcore.ErrTxTypeNotSupported
			}
		}
		return nil
	}
	var used uint64
	for _, tx := range b.Transactions() {
		used += tx.BlobGas()
	}
	if h.BlobGasUsed == nil || *h.BlobGasUsed != used || used > eip4844.MaxBlobGasPerBlock(c.ExecutionConfig(n), h.Time) {
		return fmt.Errorf("invalid blob gas, transactions use %d", used)
	}
	return nil
}
