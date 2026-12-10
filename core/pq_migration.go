package core

import (
	"errors"
	"math/big"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/params"
)

var (
	ErrMigrationRegistryCode = errors.New("PQ migration registry has contract code")
	ErrMigrationDuplicate    = errors.New("PQ migration commitment already exists")
	ErrMigrationUncommitted  = errors.New("no pre-freeze PQ migration commitment for this proof")
	ErrMigrationImmature     = errors.New("PQ migration commitment has not matured")
	ErrMigrationCompleted    = errors.New("ECDSA account was already migrated")
	ErrMigrationSource       = errors.New("PQ migration source must be a distinct ECDSA account without contract code")
	ErrMigrationEmpty        = errors.New("ECDSA account has no balance to migrate")
	ErrMigrationDestination  = errors.New("PQ sender is not the recorded migration destination")
)

type pqMigrationChange struct {
	typ     uint8
	slot    common.Hash
	height  common.Hash // commitment height plus one, or zero when consuming
	source  common.Address
	balance *big.Int
}

// checkPQMigration checks state-dependent rules for an already authenticated
// transaction. It makes no writes, so all rejections precede gas and nonce updates.
func checkPQMigration(state vm.StateDB, config *params.ChainConfig, number *big.Int, typ uint8, destination common.Address, data []byte) (pqMigrationChange, error) {
	var change pqMigrationChange
	if !types.IsPQMigrationType(typ) {
		return change, types.ErrTxTypeNotSupported
	}
	if err := types.CheckTransactionType(config, number, typ); err != nil {
		return change, err
	}
	registry := types.PQMigrationRegistryAddress()
	if state.GetCodeSize(registry) != 0 {
		return change, ErrMigrationRegistryCode
	}
	change.typ = typ
	if typ == types.PQCommitTxType {
		change.slot = types.PQMigrationCommitSlot(destination, common.BytesToHash(data))
		if state.GetState(registry, change.slot) != (common.Hash{}) {
			return change, ErrMigrationDuplicate
		}
		change.height = common.BigToHash(new(big.Int).Add(number, common.Big1))
		return change, nil
	}

	source, err := types.PQMigrationDebitSource(typ, data)
	if err != nil {
		return change, err
	}
	if source == destination || source == registry || state.GetCodeSize(source) != 0 {
		return change, ErrMigrationSource
	}
	if typ == types.PQRecoverTxType {
		if state.GetState(registry, types.PQMigrationCompletedSlot(source)) == (common.Hash{}) ||
			state.GetState(registry, types.PQMigrationDestinationSlot(source)) != types.PQMigrationDestinationValue(destination) {
			return change, ErrMigrationDestination
		}
		balance := state.GetBalance(source)
		if balance.Sign() == 0 {
			return change, ErrMigrationEmpty
		}
		change.source, change.balance = source, new(big.Int).Set(balance)
		return change, nil
	}
	if state.GetState(registry, types.PQMigrationCompletedSlot(source)) != (common.Hash{}) {
		return change, ErrMigrationCompleted
	}
	commitment, err := types.PQMigrationCommitment(destination, data)
	if err != nil {
		return change, err
	}
	change.slot = types.PQMigrationCommitSlot(destination, commitment)
	stored := state.GetState(registry, change.slot)
	if stored == (common.Hash{}) {
		return change, ErrMigrationUncommitted
	}
	commitHeight := new(big.Int).Sub(stored.Big(), common.Big1)
	if !config.IsPQTx(commitHeight) || config.IsPQDefault(commitHeight) {
		return change, ErrMigrationUncommitted
	}
	delay := new(big.Int).SetUint64(config.PQMigrationDelayBlocks)
	if delay.Sign() == 0 || new(big.Int).Sub(number, commitHeight).Cmp(delay) < 0 {
		return change, ErrMigrationImmature
	}
	balance := state.GetBalance(source)
	if balance.Sign() == 0 {
		return change, ErrMigrationEmpty
	}
	change.source, change.balance = source, new(big.Int).Set(balance)
	return change, nil
}

func (change pqMigrationChange) apply(state vm.StateDB, destination common.Address) {
	registry := types.PQMigrationRegistryAddress()
	// An account holding only storage would otherwise be eligible for EIP-158
	// empty-account deletion. The nonce also reserves the address against CREATE.
	if state.GetNonce(registry) == 0 {
		state.SetNonce(registry, 1)
	}
	if change.typ != types.PQRecoverTxType {
		state.SetState(registry, change.slot, change.height)
	}
	if change.balance != nil {
		if change.typ == types.PQRevealTxType {
			state.SetState(registry, types.PQMigrationCompletedSlot(change.source), common.Hash{31: 1})
			state.SetState(registry, types.PQMigrationDestinationSlot(change.source), types.PQMigrationDestinationValue(destination))
		}
		state.SubBalance(change.source, change.balance)
		state.AddBalance(destination, change.balance)
	}
}
