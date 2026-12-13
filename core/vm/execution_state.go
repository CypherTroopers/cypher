// Copyright 2026 The Cypherium Authors
// Licensed under the GNU Lesser General Public License, version 3 or later.

package vm

import (
	"math/big"

	local "github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/types"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/stateless"
	"github.com/ethereum/go-ethereum/core/tracing"
	eth "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/types/bal"
	ethvm "github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// executionState retains Cypherium's trie, account format, receipt metadata
// and journal. Only transaction-scoped data lives here. A reverted call frame
// must roll back both journals to the same snapshot.
type executionState struct {
	db        StateDB
	warm      map[common.Address]bool
	slots     map[storageSlot]bool
	transient map[storageSlot]common.Hash
	created   map[common.Address]bool
	undo      []func()
	snapshots map[int]int
}

type storageSlot struct {
	addr common.Address
	key  common.Hash
}

var _ ethvm.StateDB = (*executionState)(nil)

func (s *executionState) CreateAccount(a common.Address)      { s.db.CreateAccount(local.Address(a)) }
func (s *executionState) CreateContract(a common.Address)     { mark(s, s.created, a) }
func (s *executionState) IsNewContract(a common.Address) bool { return s.created[a] }
func (s *executionState) GetBalance(a common.Address) *uint256.Int {
	return uint256.MustFromBig(s.db.GetBalance(local.Address(a)))
}
func (s *executionState) SubBalance(a common.Address, v *uint256.Int, _ tracing.BalanceChangeReason) uint256.Int {
	prev := s.GetBalance(a)
	s.db.SubBalance(local.Address(a), v.ToBig())
	return *prev
}
func (s *executionState) AddBalance(a common.Address, v *uint256.Int, _ tracing.BalanceChangeReason) uint256.Int {
	prev := s.GetBalance(a)
	s.db.AddBalance(local.Address(a), v.ToBig())
	return *prev
}
func (s *executionState) GetNonce(a common.Address) uint64 { return s.db.GetNonce(local.Address(a)) }
func (s *executionState) SetNonce(a common.Address, n uint64, _ tracing.NonceChangeReason) {
	s.db.SetNonce(local.Address(a), n)
}
func (s *executionState) GetCodeHash(a common.Address) common.Hash {
	return common.Hash(s.db.GetCodeHash(local.Address(a)))
}
func (s *executionState) GetCode(a common.Address) []byte { return s.db.GetCode(local.Address(a)) }
func (s *executionState) SetCode(a common.Address, c []byte, _ tracing.CodeChangeReason) []byte {
	prev := s.GetCode(a)
	s.db.SetCode(local.Address(a), c)
	return prev
}
func (s *executionState) GetCodeSize(a common.Address) int { return s.db.GetCodeSize(local.Address(a)) }
func (s *executionState) AddRefund(v uint64)               { s.db.AddRefund(v) }
func (s *executionState) SubRefund(v uint64)               { s.db.SubRefund(v) }
func (s *executionState) GetRefund() uint64                { return s.db.GetRefund() }
func (s *executionState) GetStateAndCommittedState(a common.Address, k common.Hash) (common.Hash, common.Hash) {
	return s.GetState(a, k), common.Hash(s.db.GetCommittedState(local.Address(a), local.Hash(k)))
}
func (s *executionState) GetState(a common.Address, k common.Hash) common.Hash {
	return common.Hash(s.db.GetState(local.Address(a), local.Hash(k)))
}
func (s *executionState) SetState(a common.Address, k, v common.Hash) common.Hash {
	prev := s.GetState(a, k)
	s.db.SetState(local.Address(a), local.Hash(k), local.Hash(v))
	return prev
}
func (s *executionState) GetTransientState(a common.Address, k common.Hash) common.Hash {
	return s.transient[storageSlot{a, k}]
}
func (s *executionState) SetTransientState(a common.Address, k, v common.Hash) {
	slot := storageSlot{a, k}
	prev := s.transient[slot]
	if prev == v {
		return
	}
	s.undo = append(s.undo, func() { s.transient[slot] = prev })
	s.transient[slot] = v
}
func (s *executionState) SelfDestruct(a common.Address) { s.db.Suicide(local.Address(a)) }
func (s *executionState) HasSelfDestructed(a common.Address) bool {
	return s.db.HasSuicided(local.Address(a))
}
func (s *executionState) Exist(a common.Address) bool { return s.db.Exist(local.Address(a)) }
func (s *executionState) Empty(a common.Address) bool { return s.db.Empty(local.Address(a)) }
func (s *executionState) Touch(a common.Address)      { s.db.AddBalance(local.Address(a), new(big.Int)) }

func mark[K comparable](s *executionState, m map[K]bool, k K) {
	if !m[k] {
		m[k] = true
		s.undo = append(s.undo, func() { delete(m, k) })
	}
}
func (s *executionState) AddressInAccessList(a common.Address) bool { return s.warm[a] }
func (s *executionState) SlotInAccessList(a common.Address, k common.Hash) (bool, bool) {
	return s.warm[a], s.slots[storageSlot{a, k}]
}
func (s *executionState) AddAddressToAccessList(a common.Address) { mark(s, s.warm, a) }
func (s *executionState) AddSlotToAccessList(a common.Address, k common.Hash) {
	s.AddAddressToAccessList(a)
	mark(s, s.slots, storageSlot{a, k})
}
func (s *executionState) Prepare(r params.Rules, from, coinbase common.Address, to *common.Address, pre []common.Address, list eth.AccessList) {
	s.warm = map[common.Address]bool{from: true}
	s.slots = make(map[storageSlot]bool)
	s.transient = make(map[storageSlot]common.Hash)
	s.created = make(map[common.Address]bool)
	s.snapshots = make(map[int]int)
	s.undo = nil
	if to != nil {
		s.warm[*to] = true
	}
	if r.IsShanghai {
		s.warm[coinbase] = true
	}
	for _, a := range pre {
		s.warm[a] = true
	}
	for _, t := range list {
		s.warm[t.Address] = true
		for _, k := range t.StorageKeys {
			s.slots[storageSlot{t.Address, k}] = true
		}
	}
}
func (s *executionState) Snapshot() int {
	id := s.db.Snapshot()
	s.snapshots[id] = len(s.undo)
	return id
}
func (s *executionState) RevertToSnapshot(id int) {
	s.db.RevertToSnapshot(id)
	n := s.snapshots[id]
	for i := len(s.undo) - 1; i >= n; i-- {
		s.undo[i]()
	}
	clear(s.undo[n:])
	s.undo = s.undo[:n]
	delete(s.snapshots, id)
}
func (s *executionState) AddLog(l *eth.Log) {
	log := &types.Log{Address: local.Address(l.Address), Data: l.Data, Topics: make([]local.Hash, len(l.Topics))}
	for i, t := range l.Topics {
		log.Topics[i] = local.Hash(t)
	}
	s.db.AddLog(log)
}
func (s *executionState) AddPreimage(k common.Hash, v []byte) { s.db.AddPreimage(local.Hash(k), v) }

// The Cypherium processor owns Prepare(txHash, blockHash, index) and
// Finalise(deleteEmpty). Witnesses and Amsterdam BALs are not part of this trie.
func (s *executionState) SetTxContext(common.Hash, int, uint32) {}
func (s *executionState) Witness() *stateless.Witness           { return nil }
func (s *executionState) Finalise(params.Rules) *bal.ConstructionBlockAccessList {
	if db, ok := s.db.(interface{ Finalise(bool) }); ok {
		db.Finalise(true)
	}
	return nil
}
