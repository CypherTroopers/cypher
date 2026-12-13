// Copyright 2014 The go-ethereum Authors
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
	"errors"
	"math"
	"math/big"
	"slices"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/params"

	ethcommon "github.com/ethereum/go-ethereum/common"
	ethcore "github.com/ethereum/go-ethereum/core"
	eth "github.com/ethereum/go-ethereum/core/types"
	ethvm "github.com/ethereum/go-ethereum/core/vm"
	ethparams "github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

/*
The State Transitioning Model

A state transition is a change made when a transaction is applied to the current world state
The state transitioning model does all the necessary work to work out a valid new state root.

1) Nonce handling
2) Pre pay gas
3) Create a new state object if the recipient is \0*32
4) Value transfer
== If contract creation ==

	4a) Attempt to run transaction data
	4b) If valid, use result as code for the new state object

== end ==
5) Run Script section
6) Derive new state root
*/
type StateTransition struct {
	gp         *GasPool
	msg        Message
	gas        uint64
	gasPrice   *big.Int
	initialGas uint64
	value      *big.Int
	data       []byte
	state      vm.StateDB
	evm        *vm.EVM
}

// Message represents a message sent to a contract.
type Message interface {
	From() common.Address
	To() *common.Address

	GasPrice() *big.Int
	Gas() uint64
	Value() *big.Int

	Nonce() uint64
	CheckNonce() bool
	Data() []byte
}

// ExecutionResult includes all output after executing given evm
// message no matter the execution itself is successful or not.
type ExecutionResult struct {
	UsedGas    uint64 // Total used gas but include the refunded gas
	Err        error  // Any error encountered during the execution(listed in core/vm/errors.go)
	ReturnData []byte // Returned data from evm(function result or data supplied with revert opcode)
}

// Unwrap returns the internal evm error which allows us for further
// analysis outside.
func (result *ExecutionResult) Unwrap() error {
	return result.Err
}

// Failed returns the indicator whether the execution is successful or not
func (result *ExecutionResult) Failed() bool { return result.Err != nil }

// Return is a helper function to help caller distinguish between revert reason
// and function return. Return returns the data after execution if no error occurs.
func (result *ExecutionResult) Return() []byte {
	if result.Err != nil {
		return nil
	}
	return common.CopyBytes(result.ReturnData)
}

// Revert returns the concrete revert reason if the execution is aborted by `REVERT`
// opcode. Note the reason can be nil if no data supplied with revert opcode.
func (result *ExecutionResult) Revert() []byte {
	if result.Err != vm.ErrExecutionReverted {
		return nil
	}
	return common.CopyBytes(result.ReturnData)
}

// IntrinsicGas computes the 'intrinsic gas' for a message with the given data.
func IntrinsicGas(data []byte, contractCreation bool) (uint64, error) {
	// Set the starting gas for the raw transaction
	var gas uint64
	if contractCreation {
		gas = params.TxGasContractCreation
	} else {
		gas = params.TxGas
	}
	// Bump the required gas by the amount of transactional data
	if len(data) > 0 {
		// Zero and non-zero bytes are priced differently
		var nz uint64
		for _, byt := range data {
			if byt != 0 {
				nz++
			}
		}
		// Make sure we don't exceed uint64 for all data combinations
		nonZeroGas := params.TxDataNonZeroGasFrontier
		if (math.MaxUint64-gas)/nonZeroGas < nz {
			return 0, ErrGasUintOverflow
		}
		gas += nz * nonZeroGas

		z := uint64(len(data)) - nz
		if (math.MaxUint64-gas)/params.TxDataZeroGas < z {
			return 0, ErrGasUintOverflow
		}
		gas += z * params.TxDataZeroGas
	}
	return gas, nil
}

// NewStateTransition initialises and returns a new state transition object.
func NewStateTransition(evm *vm.EVM, msg Message, gp *GasPool) *StateTransition {
	return &StateTransition{
		gp:       gp,
		evm:      evm,
		msg:      msg,
		gasPrice: msg.GasPrice(),
		value:    msg.Value(),
		data:     msg.Data(),
		state:    evm.StateDB,
	}
}

// ApplyMessage computes the new state by applying the given message
// against the old state within the environment.
//
// ApplyMessage returns the bytes returned by any EVM execution (if it took place),
// the gas used (which includes gas refunds) and an error if it failed. An error always
// indicates a core error meaning that the message would always fail for that particular
// state and would never be accepted within a block.
func ApplyMessage(evm *vm.EVM, msg Message, gp *GasPool) (*ExecutionResult, error) {
	return NewStateTransition(evm, msg, gp).TransitionDb()
}

// to returns the recipient of the message.
func (st *StateTransition) to() common.Address {
	if st.msg == nil || st.msg.To() == nil /* contract creation */ {
		return common.Address{}
	}
	return *st.msg.To()
}

func (st *StateTransition) buyGas() error {
	mgval := new(big.Int).Mul(new(big.Int).SetUint64(st.msg.Gas()), st.gasPrice)
	if st.state.GetBalance(st.msg.From()).Cmp(mgval) < 0 {
		return ErrInsufficientFunds
	}
	if err := st.gp.SubGas(st.msg.Gas()); err != nil {
		return err
	}
	st.gas += st.msg.Gas()

	st.initialGas = st.msg.Gas()
	st.state.SubBalance(st.msg.From(), mgval)
	return nil
}

func (st *StateTransition) preCheck() error {
	// Make sure this transaction's nonce is correct.
	if st.msg.CheckNonce() {
		nonce := st.state.GetNonce(st.msg.From())
		if nonce < st.msg.Nonce() {
			return ErrNonceTooHigh
		} else if nonce > st.msg.Nonce() {
			return ErrNonceTooLow
		}
	}
	return st.buyGas()
}

// ErrTransferPrice rejects a signed price that would change the flat fee.
var ErrTransferPrice = errors.New("ordinary CPH transfers require an effective gas price of 1 gwei")

// IsFixedTransferRecipient also checks precompiles, which have no account
// bytecode. Callers must exclude calldata, access lists, blobs and authorizations.
// Always check the state immediately preceding the transaction during replay.
func IsFixedTransferRecipient(c *params.ChainConfig, n *big.Int, db vm.StateDB, to *common.Address) bool {
	if to == nil || !c.IsFixedTransfer(n) || db.GetCodeSize(*to) != 0 {
		return false
	}
	addr := ethcommon.Address(*to)
	if addr == ethparams.SystemAddress || (c.IsPrague(n) && addr == ethparams.HistoryStorageAddress) {
		return false
	}
	rules := c.ExecutionConfig(n).Rules(n, c.IsShanghai(n), 0)
	return !slices.Contains(ethvm.ActivePrecompiles(rules), addr)
}

// TransitionDb will transition the state by applying the current message and
// returning the evm execution result with following fields.
//
//   - used gas:
//     total gas used (including gas being refunded)
//   - returndata:
//     the returned data from evm
//   - concrete execution error:
//     various **EVM** error which aborts the execution,
//     e.g. ErrOutOfGas, ErrExecutionReverted
//
// However if any consensus issue encountered, return the error directly with
// nil evm execution result.
func (st *StateTransition) TransitionDb() (*ExecutionResult, error) {
	if st.evm.Execution != nil {
		return st.executeBerlin()
	}
	if m, ok := st.msg.(interface{ Typed() *eth.Transaction }); ok && m.Typed() != nil {
		return nil, ethcore.ErrTxTypeNotSupported
	}
	if st.msg.CheckNonce() && len(st.data) == 0 && IsFixedTransferRecipient(st.evm.ChainConfig(), st.evm.BlockNumber, st.state, st.msg.To()) && st.gasPrice.Cmp(big.NewInt(params.TransferGasPrice)) != 0 {
		return nil, ErrTransferPrice
	}
	// First check this message satisfies all consensus rules before
	// applying the message. The rules include these clauses
	//
	// 1. the nonce of the message caller is correct
	// 2. caller has enough balance to cover transaction fee(gaslimit * gasprice)
	// 3. the amount of gas required is available in the block
	// 4. the purchased gas is enough to cover intrinsic usage
	// 5. there is no overflow when calculating intrinsic gas
	// 6. caller has enough balance to cover asset transfer for **topmost** call

	// Check clauses 1-3, buy gas if everything is correct
	if err := st.preCheck(); err != nil {
		return nil, err
	}
	msg := st.msg
	sender := vm.AccountRef(msg.From())
	contractCreation := msg.To() == nil

	// Check clauses 4-5, subtract intrinsic gas if everything is correct
	gas, err := IntrinsicGas(st.data, contractCreation)
	if err != nil {
		return nil, err
	}
	if st.gas < gas {
		return nil, ErrIntrinsicGas
	}
	st.gas -= gas

	// Check clause 6
	if msg.Value().Sign() > 0 && !st.evm.CanTransfer(st.state, msg.From(), msg.Value()) {
		return nil, ErrInsufficientFundsForTransfer
	}
	var (
		ret   []byte
		vmerr error // vm errors do not effect consensus and are therefore not assigned to err
	)
	if contractCreation {
		ret, _, st.gas, vmerr = st.evm.Create(sender, st.data, st.gas, st.value)
	} else {
		// Increment the nonce for the next transaction
		st.state.SetNonce(msg.From(), st.state.GetNonce(sender.Address())+1)
		ret, st.gas, vmerr = st.evm.Call(sender, st.to(), st.data, st.gas, st.value)
	}
	st.refundGas()
	st.state.AddBalance(st.evm.Coinbase, new(big.Int).Mul(new(big.Int).SetUint64(st.gasUsed()), st.gasPrice))

	return &ExecutionResult{
		UsedGas:    st.gasUsed(),
		Err:        vmerr,
		ReturnData: ret,
	}, nil
}

func (st *StateTransition) refundGas() {
	// Apply refund counter, capped to half of the used gas.
	refund := st.gasUsed() / 2
	if refund > st.state.GetRefund() {
		refund = st.state.GetRefund()
	}
	st.gas += refund

	// Return ETH for remaining gas, exchanged at the original rate.
	remaining := new(big.Int).Mul(new(big.Int).SetUint64(st.gas), st.gasPrice)
	st.state.AddBalance(st.msg.From(), remaining)

	// Also return remaining gas to the block gas counter so it is
	// available for the next transaction.
	st.gp.AddGas(st.gas)
}

// gasUsed returns the amount of gas used up by the state transition.
func (st *StateTransition) gasUsed() uint64 {
	return st.initialGas - st.gas
}

// executionMessage validates 256-bit bounds before entering the EVM. Signed
// envelopes use the upstream signature and effective-price calculation.
func executionMessage(msg Message, chainID, baseFee *big.Int) (*ethcore.Message, error) {
	if m, ok := msg.(interface{ Typed() *eth.Transaction }); ok && m.Typed() != nil {
		return ethcore.TransactionToMessage(m.Typed(), eth.LatestSignerForChainID(chainID), baseFee)
	}
	if msg.Value().Sign() < 0 || msg.GasPrice().Sign() < 0 || msg.Value().BitLen() > 256 || msg.GasPrice().BitLen() > 256 {
		return nil, errors.New("transaction value or gas price outside uint256")
	}
	price := uint256.MustFromBig(msg.GasPrice())
	m := &ethcore.Message{From: ethcommon.Address(msg.From()), To: (*ethcommon.Address)(msg.To()), Nonce: msg.Nonce(),
		GasLimit: msg.Gas(), Value: uint256.MustFromBig(msg.Value()), Data: msg.Data(),
		GasPrice: price, GasFeeCap: price, GasTipCap: price}
	if !msg.CheckNonce() {
		m.SkipNonceCheck().SkipEOACheck().SkipGasLimitCapCheck()
		if call, ok := msg.(interface{ CallOptions() *ethcore.Message }); ok {
			if opts := call.CallOptions(); opts != nil {
				m.AccessList, m.SetCodeAuthorizations = opts.AccessList, opts.SetCodeAuthorizations
				m.BlobHashes, m.BlobGasFeeCap = opts.BlobHashes, opts.BlobGasFeeCap
				if opts.GasFeeCap != nil {
					m.GasFeeCap, m.GasTipCap = opts.GasFeeCap, opts.GasTipCap
					price := m.GasTipCap.ToBig()
					if baseFee != nil {
						price.Add(price, baseFee)
					}
					if price.Cmp(m.GasFeeCap.ToBig()) > 0 {
						price = m.GasFeeCap.ToBig()
					}
					m.GasPrice = uint256.MustFromBig(price)
				}
			}
		}
	}
	return m, nil
}

func executionTxError(err error) error {
	switch {
	case errors.Is(err, ethcore.ErrIntrinsicGas), errors.Is(err, ethcore.ErrFloorDataGas):
		return ErrIntrinsicGas
	case errors.Is(err, ethcore.ErrNonceTooLow):
		return ErrNonceTooLow
	case errors.Is(err, ethcore.ErrNonceTooHigh):
		return ErrNonceTooHigh
	case errors.Is(err, ethcore.ErrGasLimitReached):
		return ErrGasLimitReached
	case errors.Is(err, ethcore.ErrInsufficientFunds):
		return ErrInsufficientFunds
	default:
		return err
	}
}

func (st *StateTransition) executeBerlin() (*ExecutionResult, error) {
	evm := st.evm.Execution
	msg, err := executionMessage(st.msg, st.evm.ChainConfig().ChainID, st.evm.BaseFee)
	if err != nil {
		return nil, err
	}
	c, n := st.evm.ChainConfig(), st.evm.BlockNumber
	if (msg.BlobHashes != nil || msg.BlobGasFeeCap != nil) && !c.IsBlob(n) {
		return nil, ethcore.ErrTxTypeNotSupported
	}
	if len(msg.Data) == 0 && len(msg.AccessList) == 0 && msg.SetCodeAuthorizations == nil && msg.BlobHashes == nil &&
		IsFixedTransferRecipient(c, n, st.state, st.msg.To()) {
		if st.msg.CheckNonce() && !msg.GasPrice.Eq(uint256.NewInt(params.TransferGasPrice)) {
			return nil, ErrTransferPrice
		}
		// Never burn more than the transfer pays. Only the transaction-local
		// context changes. The header and every contract keep the real base fee.
		if evm.Context.BaseFee.Cmp(big.NewInt(params.TransferGasPrice)) > 0 {
			evm.Context.BaseFee = big.NewInt(params.TransferGasPrice)
		}
	}
	evm.Config.NoBaseFee = !st.msg.CheckNonce()
	// EIP-3607 starts with London on this chain.
	if !evm.GetRules().IsLondon {
		msg.SkipEOACheck()
	}
	res, err := ethcore.ApplyMessage(evm, msg, ethcore.NewGasPool(st.gp.Gas()))
	if err != nil {
		return nil, executionTxError(err)
	}
	if err = st.gp.SubGas(res.UsedGas); err != nil {
		return nil, err
	}
	return &ExecutionResult{UsedGas: res.UsedGas, Err: vm.ExecutionError(res.Err), ReturnData: res.ReturnData}, nil
}

// Use the same gas rules in the pool and in imported blocks. In particular
// EIP-2028 becomes effective here at Berlin, without repricing past blocks.
func validateExecutionGas(c *params.ChainConfig, n *big.Int, tx *types.Transaction, code []byte) error {
	rules := c.ExecutionConfig(n).Rules(n, c.IsShanghai(n), 0)
	if err := ethcore.CheckGasLimitCap(tx.Gas(), rules); err != nil {
		return err
	}
	if rules.IsLondon && len(code) != 0 {
		if _, ok := eth.ParseDelegation(code); !rules.IsPrague || !ok {
			return ethcore.ErrSenderNoEOA
		}
	}
	msg, err := tx.AsMessage(types.MakeSigner(c, n))
	if err != nil {
		return err
	}
	m, err := executionMessage(msg, c.ChainID, nil)
	if err != nil {
		return err
	}
	if m.GasFeeCap.Cmp(m.GasTipCap) < 0 {
		return ethcore.ErrTipAboveFeeCap
	}
	if m.To == nil {
		if err := ethvm.CheckMaxInitCodeSize(&rules, uint64(len(m.Data))); err != nil {
			return err
		}
	}
	_, _, err = ethcore.CheckIntrinsicGas(m.Data, m.AccessList, m.SetCodeAuthorizations, m.From, m.To, m.Value, m.GasLimit, rules, false)
	return executionTxError(err)
}
