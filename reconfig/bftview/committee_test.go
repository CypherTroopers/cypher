package bftview

import (
	"bytes"
	"crypto/mldsa"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto/bls"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/rlp"
)

func TestPQCommitteeRegistration(t *testing.T) {
	if err := bls.Init(bls.CurveFp254BNb); err != nil {
		t.Fatal(err)
	}
	domain := PQKeyDomain{Genesis: common.Hash{1}, ChainID: big.NewInt(16166)}
	pqPrivate, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	var blsPrivate, secondBLS bls.SecretKey
	blsPrivate.SetByCSPRNG()
	secondBLS.SetByCSPRNG()
	legacy := blsPrivate.GetPublicKey().SerializeToHexStr()
	member := &common.Cnode{Public: legacy, CoinBase: common.Address{1}.Hex(), Address: "127.0.0.1:8000"}
	second := &common.Cnode{Public: secondBLS.GetPublicKey().SerializeToHexStr(), CoinBase: common.Address{2}.Hex(), Address: "127.0.0.1:8001"}
	parent := &Committee{List: []*common.Cnode{member, second}}
	proof, err := CreatePQKeyProof(domain, common.HexToAddress(member.CoinBase), &blsPrivate, pqPrivate)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := EncodePQRegistrations([]string{proof})
	if err != nil {
		t.Fatal(err)
	}
	block := types.NewKeyBlock(&types.KeyBlockHeader{BlockType: types.PQKeyRegistration}).
		WithBody(batch, "", "", "", second.Public, second.CoinBase)
	next, err := parent.PQRegistrationCommittee(block, &domain)
	if err != nil {
		t.Fatal(err)
	}
	if next.RlpHash() == parent.RlpHash() || len(next.List) != len(parent.List) ||
		next.Leader().Public != second.Public || parent.List[0].Public != legacy {
		t.Fatal("registration did not commit the PQ member while preserving the original roster")
	}
	registered, index := next.Get(legacy, PublicKey)
	if registered == nil || index != 1 || registered.Address != member.Address || registered.CoinBase != member.CoinBase {
		t.Fatalf("the registered member lost its previous identity: %v", registered)
	}
	_, pqBytes, err := ParseMemberKey(registered.Public)
	if err != nil || !bytes.Equal(pqBytes, pqPrivate.PublicKey().Bytes()) ||
		!StrToBlsPubKey(registered.Public).IsEqual(blsPrivate.GetPublicKey()) {
		t.Fatal("inconsistent public keys in the committed roster")
	}
	replayed, _ := parent.Derive(block, nil)
	if replayed == nil || replayed.RlpHash() != next.RlpHash() {
		t.Fatal("replaying the key block produced a different roster")
	}
	if _, err := next.ApplyPQRegistrations(batch, &domain); err == nil {
		t.Fatal("duplicate enrollment was accepted")
	}
	anotherProof, err := CreatePQKeyProof(domain, common.HexToAddress(second.CoinBase), &secondBLS, pqPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if batch, err := EncodePQRegistrations([]string{anotherProof}); err != nil {
		t.Fatal(err)
	} else if _, err := next.ApplyPQRegistrations(batch, &domain); err == nil {
		t.Fatal("duplicate ML-DSA public key was accepted")
	}

	config := &params.ChainConfig{PQKeyRegistrationBlock: big.NewInt(2), PQConsensusBlock: big.NewInt(4)}
	if err := ValidateCandidateKey(config, big.NewInt(1), domain, proof, member.CoinBase); err == nil {
		t.Fatal("accepted a PQ candidate before the fork")
	}
	if err := ValidateCandidateKey(config, big.NewInt(2), domain, proof, member.CoinBase); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCandidateKey(config, big.NewInt(3), domain, legacy, member.CoinBase); err != nil {
		t.Fatal("legacy candidate should still be permitted during the registration window")
	}
	if err := ValidateCandidateKey(config, big.NewInt(4), domain, legacy, member.CoinBase); err == nil {
		t.Fatal("accepted a candidate without PQ proof at the dual-signature height")
	}
	record, err := parsePQProof(proof)
	if err != nil {
		t.Fatal(err)
	}
	for _, index := range []int{memberKeySize, proofSize - 1} {
		tampered := bytes.Clone(record)
		tampered[index] ^= 1
		if err := ValidateCandidateKey(config, big.NewInt(2), domain, proofPQPrefix+hex.EncodeToString(tampered), member.CoinBase); err == nil {
			t.Fatalf("accepted corrupted signature at byte %d", index)
		}
	}
	if err := ValidateCandidateKey(config, big.NewInt(2), domain, proof, second.CoinBase); err == nil {
		t.Fatal("proof was accepted for a different coinbase")
	}
	if err := ValidateCandidateKey(config, big.NewInt(2), PQKeyDomain{Genesis: common.Hash{2}, ChainID: domain.ChainID}, proof, member.CoinBase); err == nil {
		t.Fatal("proof was accepted for a different genesis")
	}
	if err := ValidateCandidateKey(config, big.NewInt(2), PQKeyDomain{Genesis: domain.Genesis, ChainID: big.NewInt(16167)}, proof, member.CoinBase); err == nil {
		t.Fatal("proof was accepted for a different chain ID")
	}
}

func TestPQOnlyCandidateProofCutover(t *testing.T) {
	if err := bls.Init(bls.CurveFp254BNb); err != nil {
		t.Fatal(err)
	}
	domain := PQKeyDomain{Genesis: common.Hash{1}, ChainID: big.NewInt(16166)}
	pqPrivate, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	var legacy bls.SecretKey
	legacy.SetByCSPRNG()
	identity := legacy.GetPublicKey().Serialize()
	coinbase := common.Address{2}
	oldProof, err := CreatePQKeyProof(domain, coinbase, &legacy, pqPrivate)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := CreatePQOnlyCandidateProof(domain, coinbase, identity, pqPrivate)
	if err != nil {
		t.Fatal(err)
	}
	config := &params.ChainConfig{
		PQKeyRegistrationBlock: big.NewInt(1), PQConsensusBlock: big.NewInt(2), PQRetireLegacyBlock: big.NewInt(5),
	}
	for _, item := range []struct {
		height int64
		proof  string
		valid  bool
	}{
		{4, oldProof, true}, {4, proof, false}, {5, oldProof, false}, {5, proof, true}, {9, proof, true},
	} {
		if err := ValidateCandidateKey(config, big.NewInt(item.height), domain, item.proof, coinbase.Hex()); (err == nil) != item.valid {
			t.Fatalf("candidate proof at %d: %v", item.height, err)
		}
	}
	if err := ValidateCandidateKey(config, big.NewInt(5), domain, proof, common.Address{3}.Hex()); err == nil {
		t.Fatal("candidate proof could be reused for a different coinbase")
	}
	other := domain
	other.Genesis = common.Hash{4}
	if err := ValidateCandidateKey(config, big.NewInt(5), other, proof, coinbase.Hex()); err == nil {
		t.Fatal("candidate proof could be reused on another chain")
	}
	a, err := CandidateMemberKey(oldProof)
	if err != nil {
		t.Fatal(err)
	}
	b, err := CandidateMemberKey(proof)
	if err != nil || a != b || LegacyBLSKey(proof) != hex.EncodeToString(identity) {
		t.Fatalf("candidate cutover changed the roster identity: %v", err)
	}
}

func TestEnsureCommitteeRLPReplacesCachedCommittee(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	SetCommitteeConfig(db, nil, nil)
	defer SetCommitteeConfig(nil, nil, nil)

	const keyNumber = uint64(100)
	keyHash := common.HexToHash("0x01")
	oldCommittee := &Committee{List: []*common.Cnode{{Address: "old", CoinBase: "old-coinbase", Public: "01"}}}
	newCommittee := &Committee{List: []*common.Cnode{{Address: "new", CoinBase: "new-coinbase", Public: "02"}}}
	oldRLP, err := rlp.EncodeToBytes(oldCommittee)
	if err != nil {
		t.Fatal(err)
	}
	newRLP, err := rlp.EncodeToBytes(newCommittee)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Put(rawdb.CommitteeKey(keyNumber, keyHash), oldRLP); err != nil {
		t.Fatal(err)
	}
	if loaded := LoadMember(keyNumber, keyHash, false); loaded == nil || loaded.List[0].Address != "old" {
		t.Fatalf("old committee was not cached: %#v", loaded)
	}

	changed, err := EnsureCommitteeRLP(keyNumber, keyHash, newRLP)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("replacement did not report a change")
	}
	loaded := LoadMember(keyNumber, keyHash, false)
	if loaded == nil || loaded.List[0].Address != "new" {
		t.Fatalf("stale committee remained cached: %#v", loaded)
	}
	persisted, err := db.Get(rawdb.CommitteeKey(keyNumber, keyHash))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(persisted, newRLP) {
		t.Fatal("replacement RLP was not persisted exactly")
	}

	changed, err = EnsureCommitteeRLP(keyNumber, keyHash, newRLP)
	if err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Fatal("idempotent replacement reported a change")
	}

	oldCommittee.storeInCache(keyHash, keyNumber, true)
	changed, err = EnsureCommitteeRLP(keyNumber, keyHash, newRLP)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("stale cache was not detected")
	}
	loaded = LoadMember(keyNumber, keyHash, false)
	if loaded == nil || loaded.List[0].Address != "new" {
		t.Fatalf("stale cache was not evicted: %#v", loaded)
	}
}
