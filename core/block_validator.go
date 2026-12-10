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

	"github.com/cypherium/cypher/consensus"
	"github.com/cypherium/cypher/core/state"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto/bls"
	"github.com/cypherium/cypher/metrics"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
	"github.com/cypherium/cypher/trie"
)

var invalidBlockSignature = metrics.NewRegisteredCounter("chain/validation/signature/invalid", nil)

// BlockValidator is responsible for validating block headers, uncles and
// processed state.
//
// BlockValidator implements Validator.
type BlockValidator struct {
	config *params.ChainConfig // Chain configuration options
	bc     *BlockChain         // Canonical block chain
	engine consensus.Engine    // Consensus engine used for validating
}

// NewBlockValidator returns a new block validator which is safe for re-use
func NewBlockValidator(config *params.ChainConfig, blockchain *BlockChain, engine consensus.Engine) *BlockValidator {
	validator := &BlockValidator{
		config: config,
		engine: engine,
		bc:     blockchain,
	}
	return validator
}

// ValidateBody validates the given block's uncles and verifies the block
// header's transaction and uncle roots. The headers are assumed to be already
// validated at this point.
func (v *BlockValidator) ValidateBody(block *types.Block) error {
	// Cypherium's transaction-block producer never includes uncles, and its
	// consensus engine has no uncle-validation operation. From P1, reject both
	// supplied headers and a nonempty commitment before any known-block fast
	// path so finality cannot authorize arbitrary uncle rewards. Historical
	// blocks retain their pre-fork body rules.
	if v.config.IsPQConsensus(block.Number()) && (len(block.Uncles()) != 0 || block.UncleHash() != types.EmptyUncleHash) {
		return ErrUnexpectedUncles
	}
	if err := validateBlockTxTypes(v.config, block); err != nil {
		return err
	}
	mainnet := params.IsCypheriumMainnet(v.config, v.bc.Genesis().Hash())
	if mainnet && params.IsBadBlock(block.NumberU64(), block.Hash()) {
		return fmt.Errorf("transaction root hash mismatch: number:%x, has:%x", params.BadBlockNumber, params.BadBlockHash)
	}
	if mainnet {
		for _, tx := range block.Transactions() {
			to := tx.To()
			if to == nil {
				continue
			}
			for _, banned := range params.BlackAddressList {
				if *to == banned && params.IsBlackAddressToActive(banned, block.NumberU64()) {
					return fmt.Errorf("block %d contains banned transaction to %s",
						block.NumberU64(), banned.Hex())
				}
			}
			// Sender blocking was deployed at block 286278. Avoid recovering
			// historical Frontier signatures before the rule exists.
			if !params.HasActiveBlackAddressFromRule(block.NumberU64()) {
				continue
			}
			from, err := types.Sender(types.NewEIP155Signer(v.config.ChainID), tx)
			if err != nil {
				return err
			}
			for _, banned := range params.BlackAddressList {
				if from == banned && params.IsBlackAddressFromActive(banned, block.NumberU64()) {
					return fmt.Errorf("block %d contains banned transaction from %s",
						block.NumberU64(), banned.Hex())
				}
			}
		}
	}
	// Check whether the block's known, and if not, that it's linkable
	if v.bc.HasBlockAndState(block.Hash(), block.NumberU64()) {
		return ErrKnownBlock
	}
	// Header validity is known at this point, check the uncles and transactions
	header := block.Header()
	/*??
	if err := v.engine.VerifyUncles(v.bc, block); err != nil {
		return err
	}
	if hash := types.CalcUncleHash(block.Uncles()); hash != header.UncleHash {
		return fmt.Errorf("uncle root hash mismatch: have %x, want %x", hash, header.UncleHash)
	}
	*/
	if hash := types.DeriveSha(block.Transactions(), new(trie.Trie)); hash != header.TxHash {
		return fmt.Errorf("transaction root hash mismatch: have %x, want %x", hash, header.TxHash)
	}
	if !v.bc.HasBlockAndState(block.ParentHash(), block.NumberU64()-1) {
		if !v.bc.HasBlock(block.ParentHash(), block.NumberU64()-1) {
			return consensus.ErrUnknownAncestor
		}
		return consensus.ErrPrunedAncestor
	}

	return nil
}

func validateBlockTxTypes(config *params.ChainConfig, block *types.Block) error {
	number := block.Number()
	for _, tx := range block.Transactions() {
		if err := types.CheckTransactionType(config, number, tx.Type()); err != nil {
			return err
		}
	}
	return nil
}

// ValidateState validates the various changes that happen after a state
// transition, such as amount of used gas, the receipt roots and the state root
// itself. ValidateState returns a database batch if the validation was a success
// otherwise nil and an error is returned.
//
// it also verifies if the canonical hash in the blocks state points to a valid parent hash.
func (v *BlockValidator) ValidateState(block *types.Block, statedb *state.StateDB, receipts types.Receipts, usedGas uint64) error {
	header := block.Header()
	if block.GasUsed() != usedGas {
		return fmt.Errorf("invalid gas used (remote: %d local: %d)", block.GasUsed(), usedGas)
	}
	// Validate the received block's bloom with the one derived from the generated receipts.
	// For valid blocks this should always validate to true.
	rbloom := types.CreateBloom(receipts)
	if rbloom != header.Bloom {
		return fmt.Errorf("invalid bloom (remote: %x  local: %x)", header.Bloom, rbloom)
	}
	// Tre receipt Trie's root (R = (Tr [[H1, R1], ... [Hn, R1]]))
	receiptSha := types.DeriveSha(receipts, new(trie.Trie))
	if receiptSha != header.ReceiptHash {
		return fmt.Errorf("invalid receipt root hash (remote: %x local: %x)", header.ReceiptHash, receiptSha)
	}
	// Validate the state root against the received state root and throw
	// an error if they don't match.
	if root := statedb.IntermediateRoot(v.config.IsEIP158(header.Number)); header.Root != root {
		return fmt.Errorf("invalid merkle root (remote: %x local: %x)", header.Root, root)
	}
	return nil
}

// CalcGasLimit computes the gas limit of the next block after parent. It aims
// to keep the baseline gas above the provided floor, and increase it towards the
// ceil if the blocks are full. If the ceil is exceeded, it will always decrease
// the gas allowance.
func CalcGasLimit(parent *types.Block, gasFloor, gasCeil uint64) uint64 {
	// contrib = (parentGasUsed * 3 / 2) / 1024
	contrib := (parent.GasUsed() + parent.GasUsed()/2) / params.GasLimitBoundDivisor

	// decay = parentGasLimit / 1024 -1
	decay := parent.GasLimit()/params.GasLimitBoundDivisor - 1

	/*
		strategy: gasLimit of block-to-mine is set based on parent's
		gasUsed value.  if parentGasUsed > parentGasLimit * (2/3) then we
		increase it, otherwise lower it (or leave it unchanged if it's right
		at that usage) the amount increased/decreased depends on how far away
		from parentGasLimit * (2/3) parentGasUsed is.
	*/
	limit := parent.GasLimit() - decay + contrib
	if limit < params.MinGasLimit {
		limit = params.MinGasLimit
	}
	// If we're outside our allowed gas range, we try to hone towards them
	if limit < gasFloor {
		limit = parent.GasLimit() + decay
		if limit > gasFloor {
			limit = gasFloor
		}
	} else if limit > gasCeil {
		limit = parent.GasLimit() - decay
		if limit < gasCeil {
			limit = gasCeil
		}
	}
	return limit
}

func (v *BlockValidator) VerifySignature(block *types.Block) error {
	if v.config.IsPQConsensus(block.Number()) {
		return v.verifyPQSignature(block)
	}
	if types.IsFinalityQC(block.SignInfo().Signature) || types.IsSTARKQC(block.SignInfo().Signature) || types.IsHybridSTARKQC(block.SignInfo().Signature) {
		invalidBlockSignature.Inc(1)
		return types.ErrInvalidSignature
	}
	if _, _, err := hotstuff.DecodeDualQC(block.SignInfo().Signature); err == nil {
		invalidBlockSignature.Inc(1)
		return types.ErrInvalidSignature
	}
	if _, err := hotstuff.DecodePQOnlyQC(block.SignInfo().Signature); err == nil {
		invalidBlockSignature.Inc(1)
		return types.ErrInvalidSignature
	}
	//TxHash  verify
	resolved, err := v.resolveHistoricalCommittee(block)
	if err != nil {
		return err
	}
	var mycommittee *bftview.Committee
	if resolved != nil {
		mycommittee = resolved.committee
	} else {
		mycommittee = &bftview.Committee{List: v.bc.keyBlockChain.GetCommitteeByHash(block.KeyHash())}
	}
	if len(mycommittee.List) < 2 {
		return types.ErrInvalidCommittee
	}
	var pubs []*bls.PublicKey
	if resolved != nil {
		// The old committee's public keys can still be cached under the same
		// key hash at an out-of-band transition. Verify from the checkpoint
		// itself before replacing any local data.
		pubs = mycommittee.ToBlsPublicKeysUncached()
	} else {
		pubs = mycommittee.ToBlsPublicKeys(block.KeyHash())
	}

	buf := block.CopyOrg().EncodeToBytes()
	if buf == nil {
		return types.ErrEncodeRLP
	}
	si := block.SignInfo()
	if si == nil {
		return types.ErrEmptySignature
	}

	if !hotstuff.VerifySignature(si.Signature, si.Exceptions, buf, pubs, hotstuff.CalcThreshold(len(pubs))) {
		invalidBlockSignature.Inc(1)
		return types.ErrInvalidSignature
	}
	if err := installHistoricalCommittee(resolved); err != nil {
		return err
	}
	return nil
}

func (v *BlockValidator) verifyPQSignature(block *types.Block) error {
	height := block.NumberU64()
	info := block.SignInfo()
	round, signature, err := types.DecodeFinalityQC(info.Signature)
	if err != nil {
		invalidBlockSignature.Inc(1)
		return types.ErrInvalidSignature
	}
	pqOnly := v.config.IsPQDefault(block.Number())
	stark := types.IsSTARKQC(signature)
	hybridSTARK := types.IsHybridSTARKQC(signature)
	var blsSig, pqQC []byte
	switch {
	case hybridSTARK:
		if pqOnly || !v.config.IsPQStarkQC(block.Number()) || v.bc.STARKQCVerifier() == nil {
			invalidBlockSignature.Inc(1)
			return types.ErrInvalidSignature
		}
		blsSig, pqQC, err = types.DecodeHybridSTARKQC(signature)
	case stark:
		if !pqOnly || !v.config.IsPQStarkQC(block.Number()) || v.bc.STARKQCVerifier() == nil {
			invalidBlockSignature.Inc(1)
			return types.ErrInvalidSignature
		}
		_, err = types.DecodeSTARKQC(signature)
	case pqOnly:
		pqQC, err = hotstuff.DecodePQOnlyQC(signature)
	default:
		blsSig, pqQC, err = hotstuff.DecodeDualQC(signature)
	}
	if err != nil || height == 0 {
		invalidBlockSignature.Inc(1)
		return types.ErrInvalidSignature
	}
	parent := v.bc.GetHeader(block.ParentHash(), height-1)
	if parent == nil {
		return types.ErrUnknownAncestor
	}

	// Select the signing roster from the parent transaction block. A key
	// block embedded in the current proposal takes effect for its successor.
	kbc := v.bc.keyBlockChain
	keyHash := parent.KeyHash
	if height == 1 {
		keyHash = kbc.Genesis().Hash()
	} else if parent.BlockType == types.Key_Block {
		keyBlock := types.DecodeToKeyBlock(parent.KeyInfo)
		if keyBlock == nil {
			return types.ErrInvalidCommittee
		}
		keyHash = keyBlock.Hash()
	}
	if block.KeyHash() != keyHash {
		return fmt.Errorf("%w: signing committee differs from parent block", types.ErrInvalidSignature)
	}
	keyBlock := kbc.GetBlockByHash(keyHash)
	if keyBlock == nil {
		return types.ErrUnknownAncestor
	}
	roster := bftview.LoadMember(keyBlock.NumberU64(), keyHash, false)
	if roster == nil {
		return types.ErrInvalidCommittee
	}
	keys := make(map[string][]byte, len(roster.List))
	for _, member := range roster.List {
		if member == nil {
			return types.ErrInvalidCommittee
		}
		blsKey, pqKey, err := bftview.ParseMemberKey(member.Public)
		if err != nil {
			return types.ErrInvalidCommittee
		}
		if len(pqKey) != 0 {
			keys[string(blsKey)] = pqKey
		}
	}
	if roster.RlpHash() != keyBlock.CommitteeHash() {
		return types.ErrInvalidCommittee
	}
	committee := &hotstuff.PQVoteCommittee{
		Domain:     hotstuff.NewPQVoteDomain(v.bc.Genesis().Hash(), v.config.ChainID, keyHash),
		PublicKeys: keys,
	}
	state := block.CopyOrg().EncodeToBytes()
	if state == nil {
		return types.ErrEncodeRLP
	}
	state = types.FinalityVoteState(round, state)
	group := roster.ToBlsPublicKeysUncached()
	var valid bool
	switch {
	case hybridSTARK:
		valid = hotstuff.VerifyHybridSTARKQC(blsSig, pqQC, info.Exceptions, state, group, committee, height, v.bc.STARKQCVerifier())
	case stark:
		valid = hotstuff.VerifySTARKQC(signature, info.Exceptions, state, group, committee, height, v.bc.STARKQCVerifier())
	case pqOnly:
		valid = hotstuff.VerifyPQOnlyQC(pqQC, info.Exceptions, state, group, committee, height, hotstuff.PQVoteTContext)
	default:
		valid = hotstuff.VerifyDualQC(blsSig, pqQC, info.Exceptions, state, group, committee, height, hotstuff.PQVoteTContext)
	}
	if !valid {
		invalidBlockSignature.Inc(1)
		return types.ErrInvalidSignature
	}
	return nil
}
