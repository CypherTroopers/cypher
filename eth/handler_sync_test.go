package eth

import (
	"bytes"
	"io"
	"math/big"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/consensus/ethash"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/p2p"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/rlp"
)

func completeCheckpoint(section uint64) *params.TrustedCheckpoint {
	return &params.TrustedCheckpoint{
		SectionIndex: section,
		SectionHead:  common.HexToHash("0x01"),
		CHTRoot:      common.HexToHash("0x02"),
		BloomRoot:    common.HexToHash("0x03"),
	}
}

func TestResolveTrustedCheckpointRejectsIncompleteCheckpoint(t *testing.T) {
	checkpoint := completeCheckpoint(182)
	checkpoint.BloomRoot = common.Hash{}

	if _, _, err := resolveTrustedCheckpoint(checkpoint, 0, nil); err == nil {
		t.Fatal("incomplete checkpoint was accepted")
	}
}

func TestResolveTrustedCheckpointRejectsOverflow(t *testing.T) {
	checkpoint := completeCheckpoint(^uint64(0))
	if _, _, err := resolveTrustedCheckpoint(checkpoint, 0, nil); err == nil {
		t.Fatal("overflowing checkpoint was accepted")
	}
}

func TestResolveTrustedCheckpointChecksKnownCanonicalHeader(t *testing.T) {
	checkpoint := completeCheckpoint(0)
	target := uint64(params.CHTFrequency - 1)

	_, _, err := resolveTrustedCheckpoint(checkpoint, target, func(number uint64) common.Hash {
		if number != target {
			t.Fatalf("canonical lookup number = %d, want %d", number, target)
		}
		return common.HexToHash("0xff")
	})
	if err == nil {
		t.Fatal("checkpoint contradicting the canonical chain was accepted")
	}

	number, hash, err := resolveTrustedCheckpoint(checkpoint, target, func(uint64) common.Hash {
		return checkpoint.SectionHead
	})
	if err != nil {
		t.Fatalf("matching checkpoint was rejected: %v", err)
	}
	if number != target || hash != checkpoint.SectionHead {
		t.Fatalf("resolved checkpoint = (%d, %s), want (%d, %s)", number, hash, target, checkpoint.SectionHead)
	}
}

func TestPromotePeerHeadUsesOneBlockAheadAnnouncement(t *testing.T) {
	parentHash := common.HexToHash("0x10")
	blockHash := common.HexToHash("0x11")
	peer := &peer{head: parentHash, td: big.NewInt(100)}

	if !promotePeerHead(peer, blockHash, big.NewInt(105)) {
		t.Fatal("one-block-ahead announcement did not request a downloader wakeup")
	}
	head, td := peer.Head()
	if head != blockHash || td.Cmp(big.NewInt(105)) != 0 {
		t.Fatalf("peer head after announcement = (%s, %s), want (%s, 105)", head, td, blockHash)
	}

	if promotePeerHead(peer, parentHash, big.NewInt(100)) {
		t.Fatal("stale announcement requested a downloader wakeup")
	}
	head, td = peer.Head()
	if head != blockHash || td.Cmp(big.NewInt(105)) != 0 {
		t.Fatalf("stale announcement regressed peer head to (%s, %s)", head, td)
	}
}

func TestBlockHeaderResponseUsesEncodedSize(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()
	genesis := (&core.Genesis{Config: params.TestChainConfig}).MustCommit(db)
	engine := ethash.NewFaker()
	defer engine.Close()
	chain, err := core.NewBlockChain(db, nil, params.TestChainConfig, engine, vm.Config{}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Stop()

	// Exercise header transport with the measured QC proof size.
	qc, err := types.EncodeSTARKQC(make([]byte, 267519))
	if err != nil {
		t.Fatal(err)
	}
	parent := genesis.Hash()
	for number := uint64(1); number <= 12; number++ {
		header := &types.Header{
			Number:     new(big.Int).SetUint64(number),
			Difficulty: big.NewInt(1),
			ParentHash: parent,
			SignInfo:   types.SignInfo{Signature: qc},
		}
		rawdb.WriteHeader(db, header)
		parent = header.Hash()
		rawdb.WriteCanonicalHash(db, parent, number)
	}
	query := getBlockHeadersData{Origin: hashOrNumber{Hash: parent}, Amount: 12, Reverse: true}
	encoded, err := rlp.EncodeToBytes(&query)
	if err != nil {
		t.Fatal(err)
	}
	rw := &headerQueryRW{request: p2p.Msg{Code: GetBlockHeadersMsg, Size: uint32(len(encoded)), Payload: bytes.NewReader(encoded)}}
	pm := &ProtocolManager{blockchain: chain}
	if err := pm.handleMsg(&peer{rw: rw}); err != nil {
		t.Fatal(err)
	}
	if rw.response.Code != BlockHeadersMsg || rw.response.Size > softResponseLimit {
		t.Fatalf("unexpected response code %d or size %d", rw.response.Code, rw.response.Size)
	}
	var headers []*types.Header
	if err := rw.response.Decode(&headers); err != nil {
		t.Fatal(err)
	}
	if len(headers) != 7 {
		t.Fatalf("got %d headers, want 7", len(headers))
	}
	for i, header := range headers {
		if want := uint64(12 - i); header.Number.Uint64() != want || len(header.SignInfo.Signature) != len(qc) {
			t.Fatalf("invalid header at position %d: number %s, QC size %d", i, header.Number, len(header.SignInfo.Signature))
		}
	}
}

func TestSTARKBlockAnnouncementChecksActivationHeight(t *testing.T) {
	qc, err := types.EncodeSTARKQC(make([]byte, 267519))
	if err != nil {
		t.Fatal(err)
	}
	const fork = 20
	config := &params.ChainConfig{PQStarkQCBlock: big.NewInt(fork)}
	for _, height := range []int64{fork - 1, fork, fork + 1} {
		block := types.NewBlockWithHeader(&types.Header{Number: big.NewInt(height)})
		block.SetSignature(qc, []byte{3})
		packet := newBlockData{Block: block, TD: big.NewInt(1)}
		if err := packet.sanityCheck(config); (err != nil) != (height < fork) {
			t.Fatalf("block announcement at height %d: %v", height, err)
		}
	}
}

func TestSTARKScheduleRequiresVerifierAtStartup(t *testing.T) {
	t.Setenv("CPH_STARK_QC_WORKER", "")
	config := *params.TestChainConfig
	config.PQStarkQCBlock = big.NewInt(20)
	_, err := core.NewBlockChain(nil, nil, &config, nil, vm.Config{}, nil, nil, nil)
	if err == nil || err.Error() != "pqStarkQCBlock requires a STARK QC verifier" {
		t.Fatalf("startup with a scheduled STARK fork and no verifier: %v", err)
	}
}

type headerQueryRW struct {
	request  p2p.Msg
	response p2p.Msg
}

func (rw *headerQueryRW) ReadMsg() (p2p.Msg, error) { return rw.request, nil }

func (rw *headerQueryRW) WriteMsg(msg p2p.Msg) error {
	data, err := io.ReadAll(msg.Payload)
	if err != nil {
		return err
	}
	msg.Payload = bytes.NewReader(data)
	rw.response = msg
	return nil
}
