package core

import (
	"bytes"
	"crypto/mldsa"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/crypto/bls"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
	"github.com/cypherium/cypher/rlp"
	lru "github.com/hashicorp/golang-lru"
)

func TestPQBlockCertificateUsesParentCommittee(t *testing.T) {
	if err := bls.Init(bls.CurveFp254BNb); err != nil {
		t.Fatal(err)
	}
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	bftview.SetCommitteeConfig(db, nil, nil)
	defer bftview.SetCommitteeConfig(nil, nil, nil)
	config := &params.ChainConfig{
		ChainID: big.NewInt(16166), PQBlock: big.NewInt(1), PQKeyRegistrationBlock: big.NewInt(2), PQConsensusBlock: big.NewInt(3),
		PQTxBlock: big.NewInt(4), PQStarkQCBlock: big.NewInt(4), PQDefaultBlock: big.NewInt(5), PQMigrationDelayBlocks: 1,
	}
	genesis := types.NewBlockWithHeader(&types.Header{Number: new(big.Int)})
	rawdb.WriteBlock(db, genesis)
	rawdb.WriteCanonicalHash(db, genesis.Hash(), 0)
	hc, err := NewHeaderChain(db, config, nil, func() bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	legacyRoster, upgradedRoster := new(bftview.Committee), new(bftview.Committee)
	legacyKeys := make([]bls.SecretKey, 2)
	pqKeys := make([]*mldsa.PrivateKey, len(legacyKeys))
	for i := range legacyKeys {
		legacyKeys[i].SetByCSPRNG()
		pqKeys[i], err = mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		pub := legacyKeys[i].GetPublicKey().Serialize()
		address := common.Address{byte(i + 1)}.Hex()
		legacyRoster.List = append(legacyRoster.List, &common.Cnode{Public: hex.EncodeToString(pub), CoinBase: address})
		upgradedRoster.List = append(upgradedRoster.List, &common.Cnode{
			Public: "pq1:" + hex.EncodeToString(append(pub, pqKeys[i].PublicKey().Bytes()...)), CoinBase: address,
		})
	}
	keyGenesis := types.NewKeyBlock(&types.KeyBlockHeader{Number: new(big.Int), CommitteeHash: legacyRoster.RlpHash()})
	registered := types.NewKeyBlock(&types.KeyBlockHeader{
		Number: big.NewInt(1), ParentHash: keyGenesis.Hash(), CommitteeHash: upgradedRoster.RlpHash(), BlockType: types.PQKeyRegistration,
	})
	for i, keyBlock := range []*types.KeyBlock{keyGenesis, registered} {
		rawdb.WriteKeyBlock(db, keyBlock)
		rawdb.WriteKeyBlockHash(db, keyBlock.Hash(), uint64(i))
	}
	if !bftview.WriteCommittee(0, keyGenesis.Hash(), legacyRoster) || !bftview.WriteCommittee(1, registered.Hash(), upgradedRoster) {
		t.Fatal("could not store both committees")
	}
	khc, err := NewKeyHeaderChain(db, config, func() bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	cache, err := lru.New(4)
	if err != nil {
		t.Fatal(err)
	}
	kbc := &KeyBlockChain{db: db, khc: khc, genesisBlock: keyGenesis, blockCache: cache}
	chain := &BlockChain{db: db, hc: hc, keyBlockChain: kbc, chainConfig: config, genesisBlock: genesis}
	validator := NewBlockValidator(config, chain, nil)
	before := types.NewBlockWithHeader(&types.Header{Number: big.NewInt(2), KeyHash: keyGenesis.Hash(), BlockType: types.Key_Block})
	before.SetKeyblock(registered)
	const finalityRound = 7
	wrap := func(inner []byte) []byte {
		t.Helper()
		qc, err := types.EncodeFinalityQC(finalityRound, inner)
		if err != nil {
			t.Fatal(err)
		}
		return qc
	}
	qcs := func(block *types.Block) (legacy, dual, pqOnly []byte) {
		t.Helper()
		state := block.CopyOrg().EncodeToBytes()
		if config.IsPQConsensus(block.Number()) {
			state = types.FinalityVoteState(finalityRound, state)
		}
		legacyHash := crypto.Keccak256(state)
		blsSig := legacyKeys[0].SignHash(legacyHash)
		blsSig.Add(legacyKeys[1].SignHash(legacyHash))
		domain := hotstuff.NewPQVoteDomain(genesis.Hash(), config.ChainID, block.KeyHash())
		digest := domain.Digest(block.NumberU64(), state)
		certificate := binary.BigEndian.AppendUint16([]byte{2}, uint16(len(pqKeys)))
		for _, key := range pqKeys {
			sig, err := key.SignDeterministic(digest[:], &mldsa.Options{Context: hotstuff.PQVoteTContext})
			if err != nil {
				t.Fatal(err)
			}
			certificate = append(certificate, sig...)
		}
		legacy = blsSig.Serialize()
		dual, err := hotstuff.EncodeDualQC(legacy, certificate)
		if err != nil {
			t.Fatal(err)
		}
		pqOnly, err = hotstuff.EncodePQOnlyQC(certificate)
		if err != nil {
			t.Fatal(err)
		}
		return legacy, wrap(dual), wrap(pqOnly)
	}
	legacy, dual, pqOnly := qcs(before)
	mask := []byte{3}
	before.SetSignature(dual, mask)
	if err := validator.VerifySignature(before); !errors.Is(err, types.ErrInvalidSignature) {
		t.Fatalf("dual certificate before activation: %v", err)
	}
	before.SetSignature(pqOnly, mask)
	if err := validator.VerifySignature(before); !errors.Is(err, types.ErrInvalidSignature) {
		t.Fatalf("ML-DSA-only certificate before activation: %v", err)
	}
	before.SetSignature(legacy, mask)
	if err := validator.VerifySignature(before); err != nil {
		t.Fatalf("legacy certificate before activation: %v", err)
	}
	rawdb.WriteBlock(db, before)

	embedded := types.NewKeyBlock(&types.KeyBlockHeader{Number: big.NewInt(2), ParentHash: registered.Hash()})
	at := types.NewBlockWithHeader(&types.Header{
		Number: big.NewInt(3), ParentHash: before.Hash(), KeyHash: registered.Hash(), BlockType: types.Key_Block,
	})
	at.SetKeyblock(embedded)
	legacy, dual, pqOnly = qcs(at)
	at.SetSignature(pqOnly, mask)
	if err := validator.VerifySignature(at); !errors.Is(err, types.ErrInvalidSignature) {
		t.Fatalf("ML-DSA-only certificate during dual-signature phase: %v", err)
	}
	at.SetSignature(legacy, mask)
	if err := validator.VerifySignature(at); !errors.Is(err, types.ErrInvalidSignature) {
		t.Fatalf("accepted raw BLS certificate at activation: %v", err)
	}
	at.SetSignature(dual, mask)
	if err := validator.VerifySignature(at); err != nil {
		t.Fatalf("valid certificate at activation: %v", err)
	}
	_, inner, err := types.DecodeFinalityQC(dual)
	if err != nil {
		t.Fatal(err)
	}
	at.SetSignature(inner, mask)
	if err := validator.VerifySignature(at); !errors.Is(err, types.ErrInvalidSignature) {
		t.Fatalf("accepted a P1 QC without its finality round: %v", err)
	}
	otherRound, err := types.EncodeFinalityQC(finalityRound+1, inner)
	if err != nil {
		t.Fatal(err)
	}
	at.SetSignature(otherRound, mask)
	if err := validator.VerifySignature(at); !errors.Is(err, types.ErrInvalidSignature) {
		t.Fatalf("accepted a QC at a different finality round: %v", err)
	}
	at.SetSignature(dual, mask)
	if _, err := chain.InsertReceiptChain(types.Blocks{at}, nil, 0); err == nil || !strings.Contains(err.Error(), "full sync") {
		t.Fatalf("receipt import bypassed full certificate verification: %v", err)
	}

	changed := at.Header()
	changed.KeyHash = keyGenesis.Hash()
	stale := types.NewBlockWithHeader(changed)
	_, staleQC, _ := qcs(stale)
	stale.SetSignature(staleQC, mask)
	if err := validator.VerifySignature(stale); !errors.Is(err, types.ErrInvalidSignature) {
		t.Fatalf("accepted certificate from previous signing committee: %v", err)
	}
	changed = at.Header()
	changed.KeyInfo = []byte{1}
	if err := validator.VerifySignature(types.NewBlockWithHeader(changed)); !errors.Is(err, types.ErrInvalidSignature) {
		t.Fatalf("changing embedded KeyInfo did not invalidate the certificate: %v", err)
	}

	// A normal-block branch keeps the registered committee for P2 and P3.
	normalParent := types.NewBlockWithHeader(&types.Header{
		Number: big.NewInt(3), ParentHash: before.Hash(), KeyHash: registered.Hash(),
	})
	_, parentQC, _ := qcs(normalParent)
	normalParent.SetSignature(parentQC, mask)
	rawdb.WriteBlock(db, normalParent)
	lastDual := types.NewBlockWithHeader(&types.Header{
		Number: big.NewInt(4), ParentHash: normalParent.Hash(), KeyHash: registered.Hash(),
	})
	rawdb.WriteBlock(db, lastDual)
	firstPQ := types.NewBlockWithHeader(&types.Header{
		Number: big.NewInt(5), ParentHash: lastDual.Hash(), KeyHash: registered.Hash(), BlockType: types.Key_Block,
	})
	firstPQ.SetKeyblock(embedded)
	legacy, dual, pqOnly = qcs(firstPQ)
	for _, signature := range [][]byte{legacy, dual} {
		firstPQ.SetSignature(signature, mask)
		if err := validator.VerifySignature(firstPQ); !errors.Is(err, types.ErrInvalidSignature) {
			t.Fatalf("non-PQ-only certificate at default fork: %v", err)
		}
	}
	firstPQ.SetSignature(pqOnly, mask)
	if err := validator.VerifySignature(firstPQ); err != nil {
		t.Fatalf("valid ML-DSA-only key-block certificate: %v", err)
	}
	changed = firstPQ.Header()
	changed.KeyInfo = []byte{1}
	if err := validator.VerifySignature(types.NewBlockWithHeader(changed)); !errors.Is(err, types.ErrInvalidSignature) {
		t.Fatalf("ML-DSA certificate failed to bind the embedded key block: %v", err)
	}

	// This stub checks the statement passed to the proof backend at import.
	proof := bytes.Repeat([]byte{0x41}, 267519)
	proofQC, err := types.EncodeSTARKQC(proof)
	if err != nil {
		t.Fatal(err)
	}
	forkQC := wrap(proofQC)
	at.SetSignature(forkQC, mask)
	if err := validator.VerifySignature(at); !errors.Is(err, types.ErrInvalidSignature) {
		t.Fatalf("accepted STARK QC before activation: %v", err)
	}
	firstPQ.SetSignature(forkQC, mask)
	if err := validator.VerifySignature(firstPQ); !errors.Is(err, types.ErrInvalidSignature) {
		t.Fatalf("accepted STARK QC without verifier: %v", err)
	}
	domain := hotstuff.NewPQVoteDomain(genesis.Hash(), config.ChainID, registered.Hash())
	digest := domain.Digest(firstPQ.NumberU64(), types.FinalityVoteState(finalityRound, firstPQ.CopyOrg().EncodeToBytes()))
	chain.starkQCBackend.Verify = func(statement hotstuff.STARKQCStatement, received []byte) error {
		if statement.Digest != digest || statement.CommitteeSize != len(pqKeys) || !bytes.Equal(statement.SignerMask, mask) ||
			len(statement.PublicKeys) != len(pqKeys) || !bytes.Equal(statement.PublicKeys[0], pqKeys[0].PublicKey().Bytes()) ||
			!bytes.Equal(statement.PublicKeys[1], pqKeys[1].PublicKey().Bytes()) || !bytes.Equal(received, proof) {
			return errors.New("test proof statement mismatch")
		}
		return nil
	}
	if err := validator.VerifySignature(firstPQ); err != nil {
		t.Fatalf("STARK QC at activation: %v", err)
	}
	changed.SignInfo.Signature = forkQC
	if err := validator.VerifySignature(types.NewBlockWithHeader(changed)); !errors.Is(err, types.ErrInvalidSignature) {
		t.Fatalf("STARK QC failed to bind the embedded key block: %v", err)
	}
	firstPQ.SetSignature(pqOnly, mask)
	if err := validator.VerifySignature(firstPQ); err != nil {
		t.Fatalf("native ML-DSA QC during the STARK rollout: %v", err)
	}

	// At P2 a proof compresses only the PQ half: BLS remains mandatory, even
	// when P3 has not yet been scheduled. Verify the block import path itself.
	config.PQDefaultBlock = nil
	p2Legacy, p2Dual, p2PQOnly := qcs(lastDual)
	digest = domain.Digest(lastDual.NumberU64(), types.FinalityVoteState(finalityRound, lastDual.CopyOrg().EncodeToBytes()))
	hybrid, err := types.EncodeHybridSTARKQC(p2Legacy, proofQC)
	if err != nil {
		t.Fatal(err)
	}
	p2Hybrid := wrap(hybrid)
	for _, signature := range [][]byte{p2Dual, p2Hybrid} {
		lastDual.SetSignature(signature, mask)
		if err := validator.VerifySignature(lastDual); err != nil {
			t.Fatalf("valid P2 QC with unscheduled P3 rejected: %v", err)
		}
	}
	for _, signature := range [][]byte{p2Legacy, p2PQOnly, forkQC, hybrid} {
		lastDual.SetSignature(signature, mask)
		if err := validator.VerifySignature(lastDual); !errors.Is(err, types.ErrInvalidSignature) {
			t.Fatalf("P2 accepted missing BLS or an unwrapped certificate: %v", err)
		}
	}
	// Both halves remain bound to the same proposal. Reusing a BLS signature
	// from another block cannot authenticate this P2 proof.
	badHybrid, err := types.EncodeHybridSTARKQC(legacy, proofQC)
	if err != nil {
		t.Fatal(err)
	}
	lastDual.SetSignature(wrap(badHybrid), mask)
	if err := validator.VerifySignature(lastDual); !errors.Is(err, types.ErrInvalidSignature) {
		t.Fatalf("P2 accepted BLS and STARK for different proposals: %v", err)
	}
	config.PQDefaultBlock = big.NewInt(5)
	firstPQ.SetSignature(p2Hybrid, mask)
	if err := validator.VerifySignature(firstPQ); !errors.Is(err, types.ErrInvalidSignature) {
		t.Fatalf("P3 accepted the P2 hybrid QC format: %v", err)
	}
}

func TestPQEmbeddedCommitteeTransitions(t *testing.T) {
	if err := bls.Init(bls.CurveFp254BNb); err != nil {
		t.Fatal(err)
	}
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	config := &params.ChainConfig{
		ChainID: big.NewInt(16166), PQKeyRegistrationBlock: big.NewInt(10), PQConsensusBlock: big.NewInt(11),
	}
	bc := &BlockChain{
		db: db, chainConfig: config, keyBlockChain: &KeyBlockChain{db: db, chainConfig: config},
		genesisBlock: types.NewBlockWithHeader(&types.Header{Number: new(big.Int)}),
	}
	keyParent := types.NewKeyBlock(&types.KeyBlockHeader{Number: big.NewInt(1), Difficulty: big.NewInt(1)})
	rawdb.WriteKeyBlock(db, keyParent)
	newMember := func(index byte) (*common.Cnode, string, string) {
		t.Helper()
		pq, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		var legacy bls.SecretKey
		legacy.SetByCSPRNG()
		coinbase := common.Address{index}
		proof, err := bftview.CreatePQKeyProof(bc.PQKeyDomain(), coinbase, &legacy, pq)
		if err != nil {
			t.Fatal(err)
		}
		public := legacy.GetPublicKey()
		pqOnly, err := bftview.CreatePQOnlyCandidateProof(bc.PQKeyDomain(), coinbase, public.Serialize(), pq)
		if err != nil {
			t.Fatal(err)
		}
		return &common.Cnode{Public: public.SerializeToHexStr(), CoinBase: coinbase.Hex()}, proof, pqOnly
	}
	leader, leaderProof, _ := newMember(1)
	outgoing, _, _ := newMember(2)
	parent := &bftview.Committee{List: []*common.Cnode{leader, outgoing}}
	raw, err := rlp.EncodeToBytes(parent)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Put(rawdb.CommitteeKey(1, keyParent.Hash()), raw); err != nil {
		t.Fatal(err)
	}
	batch, err := bftview.EncodePQRegistrations([]string{leaderProof})
	if err != nil {
		t.Fatal(err)
	}
	registration := types.NewKeyBlock(&types.KeyBlockHeader{
		Number: big.NewInt(2), T_Number: 9, ParentHash: keyParent.Hash(), BlockType: types.PQKeyRegistration,
	}).WithBody(batch, "", "", "", leader.Public, leader.CoinBase)
	activeRoster, err := parent.PQRegistrationCommittee(registration, nil)
	if err != nil {
		t.Fatal(err)
	}
	registration.SetCommitteeHash(activeRoster.RlpHash())
	makeBlock := func(height int64, keyBlock *types.KeyBlock) *types.Block {
		block := types.NewBlockWithHeader(&types.Header{Number: big.NewInt(height), KeyHash: keyBlock.ParentHash(), BlockType: types.Key_Block})
		block.SetKeyblock(keyBlock)
		return block
	}
	if err := bc.ValidateEmbeddedKeyBlock(makeBlock(9, registration), registration); err == nil {
		t.Fatal("committee registration was accepted before activation")
	}
	verifiedRoster, err := bc.checkEmbeddedKeyBlock(makeBlock(10, registration), registration)
	if err != nil || verifiedRoster.RlpHash() != activeRoster.RlpHash() {
		t.Fatalf("committee registration block at activation: %v", err)
	}
	if err := bc.storeEmbeddedPQCommittee(registration, verifiedRoster); err != nil {
		t.Fatal(err)
	}
	rawdb.WriteKeyBlock(db, registration)

	candidate, candidateProof, pqOnlyProof := newMember(3)
	mined := types.NewKeyBlock(&types.KeyBlockHeader{
		Number: big.NewInt(3), T_Number: 10, ParentHash: registration.Hash(), BlockType: types.PowReconfig,
	})
	upgradedLeader := activeRoster.Leader()
	pqCandidate := mined.WithBody(candidateProof, candidate.CoinBase, outgoing.Public, outgoing.CoinBase, upgradedLeader.Public, upgradedLeader.CoinBase)
	expected, out := activeRoster.Derive(pqCandidate, candidate)
	if expected == nil || out != outgoing {
		t.Fatal("could not derive the PQ candidate's new committee")
	}
	pqCandidate.SetCommitteeHash(expected.RlpHash())
	memberKey, err := bftview.CandidateMemberKey(candidateProof)
	if err != nil {
		t.Fatal(err)
	}
	committee, err := bc.checkEmbeddedKeyBlock(makeBlock(11, pqCandidate), pqCandidate)
	if err != nil || committee.In().Public != memberKey {
		t.Fatalf("could not reconstruct a mined PQ candidate during sync: %v", err)
	}
	legacyCandidate := mined.WithBody(candidate.Public, candidate.CoinBase, outgoing.Public, outgoing.CoinBase, upgradedLeader.Public, upgradedLeader.CoinBase)
	if err := bc.ValidateEmbeddedKeyBlock(makeBlock(11, legacyCandidate), legacyCandidate); err == nil {
		t.Fatal("legacy candidate was accepted at the dual-signature height")
	}
	config.PQRetireLegacyBlock = big.NewInt(12)
	if err := bc.ValidateEmbeddedKeyBlock(makeBlock(12, pqCandidate), pqCandidate); err == nil {
		t.Fatal("a key block included a dual ownership proof after retirement")
	}
	if err := bc.ValidateEmbeddedKeyBlock(makeBlock(12, registration), registration); err == nil {
		t.Fatal("legacy registration block accepted after retirement")
	}
	mined = types.NewKeyBlock(&types.KeyBlockHeader{
		Number: big.NewInt(3), T_Number: 11, ParentHash: registration.Hash(), BlockType: types.PowReconfig,
	})
	retired := mined.WithBody(pqOnlyProof, candidate.CoinBase, outgoing.Public, outgoing.CoinBase, upgradedLeader.Public, upgradedLeader.CoinBase)
	retired.SetCommitteeHash(expected.RlpHash())
	committee, err = bc.checkEmbeddedKeyBlock(makeBlock(12, retired), retired)
	if err != nil || committee.In().Public != memberKey {
		t.Fatalf("could not reconstruct a post-retirement candidate during sync: %v", err)
	}
}

func TestKeyBlockValidationFork(t *testing.T) {
	config := *params.MainnetChainConfig
	if config.IsKeyBlockValidation(big.NewInt(450000)) {
		t.Fatal("key block validation is already active on mainnet")
	}
	config.KeyBlockValidationBlock = big.NewInt(450000)
	if err := config.CheckConfigForkOrder(); err != nil {
		t.Fatal(err)
	}
	if config.IsKeyBlockValidation(big.NewInt(449999)) || !config.IsKeyBlockValidation(big.NewInt(450000)) {
		t.Fatal("key block checks did not activate at the configured transaction height")
	}
}

func TestEmbeddedKeyBlockCommittee(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	chain := &KeyBlockChain{db: db}
	parent := types.NewKeyBlock(&types.KeyBlockHeader{Number: big.NewInt(1), Difficulty: big.NewInt(1)})
	rawdb.WriteKeyBlock(db, parent)
	previous := &bftview.Committee{List: []*common.Cnode{
		{Public: "old-leader", CoinBase: "old-coinbase"},
		{Public: "new-leader", CoinBase: "new-coinbase"},
		{Public: "third", CoinBase: "third-coinbase"},
	}}
	raw, err := rlp.EncodeToBytes(previous)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Put(rawdb.CommitteeKey(1, parent.Hash()), raw); err != nil {
		t.Fatal(err)
	}
	expected := &bftview.Committee{List: []*common.Cnode{previous.List[1], previous.List[2], previous.List[0]}}
	embedded := func(kind uint8, parentHash, committeeHash, signingCommittee common.Hash) *types.Block {
		keyBlock := types.NewKeyBlock(&types.KeyBlockHeader{
			Number: big.NewInt(2), Difficulty: big.NewInt(1), ParentHash: parentHash,
			BlockType: kind, CommitteeHash: committeeHash,
		}).WithBody("old-leader", "old-coinbase", "", "", "new-leader", "new-coinbase")
		block := types.NewBlockWithHeader(&types.Header{
			Number: big.NewInt(450000), BlockType: types.Key_Block, KeyHash: signingCommittee,
		})
		block.SetKeyblock(keyBlock)
		return block
	}

	if err := chain.validateEmbeddedKeyBlock(embedded(types.PaceReconfig, parent.Hash(), expected.RlpHash(), parent.Hash())); err != nil {
		t.Fatalf("valid embedded key block: %v", err)
	}
	cases := []struct {
		name  string
		block *types.Block
		want  string
	}{
		{"unknown type", embedded(0xff, parent.Hash(), expected.RlpHash(), parent.Hash()), "unsupported"},
		{"wrong signing committee", embedded(types.PaceReconfig, parent.Hash(), expected.RlpHash(), common.Hash{1}), "differs from"},
		{"mismatched commitment", embedded(types.PaceReconfig, parent.Hash(), common.Hash{1}, parent.Hash()), "committee commitment"},
		{"missing key block", types.NewBlockWithHeader(&types.Header{Number: big.NewInt(450000)}), "invalid embedded key block"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := chain.validateEmbeddedKeyBlock(tc.block); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validation error = %v, want %q", err, tc.want)
			}
		})
	}
	missing := common.Hash{2}
	if err := chain.validateEmbeddedKeyBlock(embedded(types.PaceReconfig, missing, expected.RlpHash(), missing)); !errors.Is(err, types.ErrUnknownAncestor) {
		t.Fatalf("missing key parent: %v", err)
	}
}
