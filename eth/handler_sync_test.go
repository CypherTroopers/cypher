package eth

import (
	"bytes"
	"fmt"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/consensus/ethash"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/forkid"
	"github.com/cypherium/cypher/core/rawdb"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/core/vm"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/crypto/bls"
	"github.com/cypherium/cypher/eth/downloader"
	"github.com/cypherium/cypher/eth/fetcher"
	"github.com/cypherium/cypher/event"
	"github.com/cypherium/cypher/p2p"
	"github.com/cypherium/cypher/p2p/enode"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/rlp"
	"github.com/cypherium/cypher/trie"

	ethcommon "github.com/ethereum/go-ethereum/common"
	ethtypes "github.com/ethereum/go-ethereum/core/types"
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

func TestEthProtocolStages(t *testing.T) {
	if DefaultConfig.ProtocolStage != 3 {
		t.Fatal("default stage must advertise eth/66 through eth/69")
	}
	for i, want := range [][]uint{{66, 65, 64, 63}, {68, 67, 66, 65, 64}, {69, 68, 67, 66}} {
		got, err := ProtocolVersionsForStage(uint64(i + 1))
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("stage %d: %v, %v", i+1, got, err)
		}
		for _, v := range got {
			proto := new(ProtocolManager).makeProtocol(v)
			if proto.Version != v || proto.Length != 17 && v < 69 || proto.Length != 18 && v == 69 {
				t.Fatalf("invalid eth/%d capability", v)
			}
		}
	}
	for _, stage := range []uint64{0, 4} {
		if _, err := ProtocolVersionsForStage(stage); err == nil {
			t.Fatalf("invalid stage %d accepted", stage)
		}
	}
}

type wirePool struct {
	txPool
	txs types.Transactions
}

func (pool wirePool) Get(hash common.Hash) *types.Transaction {
	for _, tx := range pool.txs {
		if tx.Hash() == hash {
			return tx
		}
	}
	return nil
}
func (pool wirePool) Has(hash common.Hash) bool { return pool.Get(hash) != nil }
func (pool wirePool) Pending() (map[common.Address]types.Transactions, error) {
	return map[common.Address]types.Transactions{{}: pool.txs}, nil
}

func wirePeers(t *testing.T, version int, pool wirePool) (*peer, *peer) {
	t.Helper()
	left, right := p2p.MsgPipe()
	timer := time.AfterFunc(10*time.Second, func() { left.Close() })
	t.Cleanup(func() { timer.Stop(); left.Close() })
	return newPeer(version, p2p.NewPeer(enode.ID{1}, "left", nil), left, pool.Get),
		newPeer(version, p2p.NewPeer(enode.ID{2}, "right", nil), right, pool.Get)
}

func wireMsg(t *testing.T, code uint64, payload any) p2p.Msg {
	t.Helper()
	b, err := rlp.EncodeToBytes(payload)
	if err != nil {
		t.Fatal(err)
	}
	return p2p.Msg{Code: code, Size: uint32(len(b)), Payload: bytes.NewReader(b)}
}

type shortSyncPeer struct {
	*peer
	t *testing.T
}

func (p shortSyncPeer) RequestNodeData(hashes []common.Hash) error {
	p.t.Error("sync without a pivot requested remote state")
	return p.peer.RequestNodeData(hashes)
}

// Exercise the actual downloader and committee signature verification across two
// independent chain databases. Only mining the Ethash seal is simulated.
func TestEthSignedChainSync(t *testing.T) {
	if err := bls.Init(bls.CurveFp254BNb); err != nil {
		t.Fatal(err)
	}
	cfg := *params.MainnetChainConfig
	cfg.GenCommittee = make(params.GenesisCommittee)
	var keys [4]bls.SecretKey
	for i := range keys {
		keys[i].SetByCSPRNG()
		cfg.GenCommittee[i] = common.Cnode{Public: fmt.Sprintf("%x", keys[i].GetPublicKey().Serialize()), CoinBase: fmt.Sprintf("%040x", i+1)}
	}
	sk, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	from := crypto.PubkeyToAddress(sk.PublicKey)
	to := common.Address{0x42}
	alloc := core.GenesisAlloc{from: {Balance: big.NewInt(params.Ether)}}
	tx, err := types.SignTx(types.NewTransaction(0, to, big.NewInt(7), 21000, big.NewInt(params.GWei), nil), types.NewEIP155Signer(cfg.ChainID), sk)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bftview.SetCommitteeConfig(nil, nil, nil) })
	engine := ethash.NewFaker()
	makeChain := func(t *testing.T, mode downloader.SyncMode) *ProtocolManager {
		t.Helper()
		db := rawdb.NewMemoryDatabase()
		t.Cleanup(func() { db.Close() })
		mux := new(event.TypeMux)
		bftview.SetCommitteeConfig(db, nil, nil)
		(&core.GenesisKey{Config: &cfg, Difficulty: big.NewInt(131072)}).MustCommit(db)
		(&core.Genesis{Config: &cfg, Difficulty: big.NewInt(131072), GasLimit: 8000000, Alloc: alloc}).MustCommit(db)
		kbc, err := core.NewKeyBlockChain(&Ethereum{}, db, nil, &cfg, engine, mux)
		if err != nil {
			t.Fatal(err)
		}
		bc, err := core.NewBlockChain(db, &core.CacheConfig{TrieDirtyDisabled: true}, &cfg, engine, vm.Config{}, nil, nil, kbc)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(bc.Stop)
		pm, err := NewProtocolManager(&cfg, nil, mode, 16166, mux, wirePool{}, engine, bc, db, 1, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pm.downloader.Terminate)
		return pm
	}
	server := makeChain(t, downloader.FullSync)
	genesis := server.blockchain.Genesis()
	blocks, _ := core.GenerateChain(&cfg, genesis, engine, server.chaindb, 1, func(_ int, b *core.BlockGen) { b.AddTx(tx) })
	h := blocks[0].Header()
	h.KeyHash = rawdb.ReadHeadKeyBlockHash(server.chaindb)
	block := blocks[0].WithSeal(h)
	sign := func(b *types.Block) {
		hash := crypto.Keccak256(b.CopyOrg().EncodeToBytes())
		sig := keys[0].SignHash(hash)
		for i := 1; i < len(keys); i++ {
			sig.Add(keys[i].SignHash(hash))
		}
		b.SetSignature(sig.Serialize(), []byte{15})
	}
	sign(block)
	// Follow the transfer with a signed change of leader. Reconfiguration
	// reads the canonical key head while handling the import notification.
	roster := bftview.LoadMember(0, h.KeyHash, false).Copy()
	roster.Add(nil, 1, "")
	key := types.NewKeyBlock(&types.KeyBlockHeader{
		ParentHash: h.KeyHash, Number: big.NewInt(1), Time: block.Time(), Difficulty: big.NewInt(131072),
		BlockType: types.TimeReconfig, T_Number: block.NumberU64(), CommitteeHash: roster.RlpHash(),
	}).WithBody(roster.In().Public, roster.In().CoinBase, "", "", roster.Leader().Public, roster.Leader().CoinBase)
	next, _ := core.GenerateChain(&cfg, block, engine, server.chaindb, 1, nil)
	kh := next[0].Header()
	kh.BlockType, kh.KeyHash, kh.KeyInfo = types.Key_Block, h.KeyHash, key.EncodeToBytes()
	transition := next[0].WithSeal(kh)
	sign(transition)
	if _, err := server.blockchain.InsertChain(types.Blocks{block, transition}); err != nil {
		t.Fatal(err)
	}
	td := server.blockchain.GetTdByHash(transition.Hash())
	for _, version := range ProtocolVersions {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			initial := downloader.FastSync
			if version == eth66 {
				// Resuming below a stored pivot can re-enable fast sync even if
				// the downloader was created without an in-memory trie bloom.
				initial = downloader.FullSync
			}
			client := makeChain(t, initial)
			var notified bool
			client.blockchain.ProcInsertDone = func(b *types.Block) {
				if b.BlockType() == types.Key_Block {
					current := client.blockchain.GetKeyChainReader().CurrentHeader()
					if current.Hash() != key.Hash() || rawdb.ReadHeadKeyBlockHash(client.chaindb) != key.Hash() {
						t.Error("committee was notified before the new key head was installed")
					}
					notified = true
				}
			}
			if initial == downloader.FullSync {
				rawdb.WriteLastPivotNumber(client.chaindb, 1)
			}
			left, right := wirePeers(t, int(version), wirePool{})
			done := make(chan error, 2)
			handshake := func(pm *ProtocolManager, p *peer) {
				head := pm.blockchain.CurrentBlock()
				done <- p.Handshake(16166, pm.blockchain.GetTdByHash(head.Hash()), head.Hash(), head.NumberU64(), genesis.Hash(), forkid.NewID(pm.blockchain), pm.forkFilter)
			}
			go handshake(client, left)
			go handshake(server, right)
			for range 2 {
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
			head, work := left.Head()
			if head != transition.Hash() || work.Cmp(td) != 0 {
				t.Fatal("handshake lost PoW head")
			}
			if version == 69 && left.Info().BlockRange.LatestBlock != transition.NumberU64() {
				t.Fatal("wrong status range")
			}
			// A short full sync re-executes transactions, so request the stored
			// receipts separately and verify the resulting trie root too.
			go func() { done <- server.handleMsg(right) }()
			if err := left.RequestReceipts([]common.Hash{block.Hash()}); err != nil {
				t.Fatal(err)
			}
			msg, err := left.rw.ReadMsg()
			if err != nil || msg.Code != ReceiptsMsg {
				t.Fatal("receipt reply missing", err)
			}
			if _, _, err := left.unwrap(&msg); err != nil {
				t.Fatal(err)
			}
			batches, err := decodeReceipts(int(version), msg)
			if err != nil || len(batches) != 1 || types.DeriveSha(types.Receipts(batches[0]), new(trie.Trie)) != block.ReceiptHash() {
				t.Fatal("wrong receipt response", err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if err := client.downloader.RegisterPeer(left.id, int(version), shortSyncPeer{left, t}); err != nil {
				t.Fatal(err)
			}
			mode, _ := client.chainSync.modeAndLocalHead()
			if (mode == downloader.FastSync) != (version <= 66) {
				t.Fatalf("wrong sync mode %v", mode)
			}
			client.blockFetcher.Start()
			defer client.blockFetcher.Stop()
			handle := func(pm *ProtocolManager, p *peer) {
				for {
					if err := pm.handleMsg(p); err != nil {
						done <- err
						return
					}
				}
			}
			go handle(client, left)
			go handle(server, right)
			result := make(chan error, 1)
			go func() { result <- client.downloader.Synchronise(left.id, head, work, mode) }()
			select {
			case err := <-result:
				if err != nil {
					t.Errorf("sync: %v", err)
				}
			case err := <-done:
				t.Errorf("wire: %v", err)
				done <- err
				client.downloader.Cancel()
			case <-time.After(5 * time.Second):
				t.Error("sync timeout")
				client.downloader.Cancel()
			}
			left.rw.(*p2p.MsgPipeRW).Close()
			<-done
			<-done
			if !notified || client.blockchain.CurrentBlock().Hash() != head || client.blockchain.GetTdByHash(head).Cmp(td) != 0 {
				t.Fatal("signed key transition missing after sync")
			}
			got := client.blockchain.GetBlockByNumber(block.NumberU64())
			if got.Hash() != block.Hash() || got.KeyHash() != h.KeyHash || !bytes.Equal(got.SignInfo().Signature, block.SignInfo().Signature) || got.GasUsed() != 21000 {
				t.Fatalf("incorrect imported block %d, hash %s", got.NumberU64(), got.Hash())
			}
			st, err := client.blockchain.State()
			if err != nil || st.GetBalance(to).Int64() != 7 || st.GetBalance(from).Int64() != params.Ether-7-21000*params.GWei {
				t.Fatal("transfer accounting mismatch", err)
			}
		})
	}
	t.Run("invalid-key", func(t *testing.T) {
		client := makeChain(t, downloader.FullSync)
		if _, err := client.blockchain.InsertChain(types.Blocks{block}); err != nil {
			t.Fatal(err)
		}
		client.blockchain.ProcInsertDone = func(*types.Block) { t.Error("notified for invalid key") }
		header := transition.Header()
		header.KeyInfo = []byte{0xff}
		bad := transition.WithSeal(header)
		sign(bad)
		// The body and state may be cached after the first failed import.
		// Retrying that known block must still check its embedded key.
		for range 2 {
			if _, err := client.blockchain.InsertChain(types.Blocks{bad}); err == nil {
				t.Fatal("accepted malformed key")
			}
			if client.blockchain.CurrentBlock().Hash() != block.Hash() || rawdb.ReadHeadBlockHash(client.chaindb) != block.Hash() ||
				client.blockchain.GetKeyChainReader().CurrentHeader().Hash() != h.KeyHash || rawdb.ReadHeadKeyBlockHash(client.chaindb) != h.KeyHash {
				t.Fatal("malformed key changed a canonical head")
			}
		}
	})
}

func TestEthReceiptWire(t *testing.T) {
	receipts := types.Receipts{types.NewReceipt(make([]byte, 32), false, 21000), types.NewReceipt(nil, true, 42000), types.NewReceipt(nil, false, 63000)}
	receipts[1].Type = 2
	receipts[2].Type = 4
	receipts[2].Logs = []*types.Log{{Address: common.Address{1}, Topics: []common.Hash{{2}}, Data: []byte{3}}}
	receipts[2].Bloom = types.CreateBloom(receipts)
	root := types.DeriveSha(receipts, new(trie.Trie))
	for _, version := range []int{66, 68, 69} {
		raw, err := encodeReceipts(version, receipts)
		if err != nil {
			t.Fatal(err)
		}
		if (len(raw) < 256) != (version == 69) {
			t.Fatal("wrong receipt bloom framing")
		}
		got, err := decodeReceipts(version, wireMsg(t, ReceiptsMsg, []rlp.RawValue{raw, {0xc0}}))
		if err != nil || len(got) != 2 || len(got[1]) != 0 || types.DeriveSha(types.Receipts(got[0]), new(trie.Trie)) != root {
			t.Fatalf("eth/%d receipt root mismatch: %v", version, err)
		}
	}
}

func TestEthPooledTransactions(t *testing.T) {
	to := common.Address{1}
	txs := types.Transactions{
		types.NewTransaction(0, to, big.NewInt(1), 21000, big.NewInt(params.GWei), nil),
		types.NewTypedTransaction(&ethtypes.DynamicFeeTx{ChainID: big.NewInt(16166), To: (*ethcommon.Address)(&to), Gas: 21000, GasFeeCap: big.NewInt(params.GWei), GasTipCap: big.NewInt(1)}),
	}
	pool := wirePool{txs: txs}
	for version := 65; version <= 69; version++ {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			left, right := wirePeers(t, version, pool)
			peers := newPeerSet()
			if err := peers.Register(right, func(string) {}); err != nil {
				t.Fatal(err)
			}
			defer peers.Unregister(right.id)
			server := &ProtocolManager{txpool: pool}
			var received []*types.Transaction
			client := &ProtocolManager{acceptTxs: 1}
			client.txFetcher = fetcher.NewTxFetcher(func(common.Hash) bool { return false }, func(txs []*types.Transaction) []error {
				received = txs
				return make([]error, len(txs))
			}, func(_ string, hashes []common.Hash) error { return left.RequestTxs(hashes) })
			client.txFetcher.Start()
			defer client.txFetcher.Stop()
			server.syncTransactions(right)
			if err := client.handleMsg(left); err != nil {
				t.Fatal(err)
			}
			if version >= 68 {
				for _, tx := range txs {
					meta, ok := left.announcedTxs.Peek(tx.Hash())
					raw, err := tx.MarshalBinary()
					if !ok || err != nil || meta != (txMetadata{tx.Type(), uint32(len(raw))}) {
						t.Fatalf("bad type or size for tx %d: %v", tx.Type(), meta)
					}
				}
			}
			done := make(chan error, 1)
			go func() { done <- server.handleMsg(right) }()
			if err := client.handleMsg(left); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if len(received) != len(txs) || received[0].Hash() == received[1].Hash() {
				t.Fatal("missing or duplicate transaction")
			}
			for _, tx := range received {
				if !pool.Has(tx.Hash()) {
					t.Fatal("wrong transaction")
				}
			}
		})
	}
}

func TestEthRequestIDs(t *testing.T) {
	left, right := wirePeers(t, eth66, wirePool{})
	var ids []uint64
	for _, code := range []uint64{GetBlockHeadersMsg, GetBlockBodiesMsg, GetNodeDataMsg, GetReceiptsMsg, GetPooledTransactionsMsg} {
		done := make(chan error, 1)
		go func() {
			if code == GetBlockHeadersMsg {
				done <- left.RequestHeadersByNumber(7, 1, 0, false)
			} else {
				done <- left.request(code, []common.Hash{{1}}, downloadRequest)
			}
		}()
		msg, err := right.rw.ReadMsg()
		if err != nil || msg.Code != code {
			t.Fatal("missing request", code, err)
		}
		var packet struct {
			ID      uint64
			Payload rlp.RawValue
		}
		if err := msg.Decode(&packet); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if slices.Contains(ids, packet.ID) {
			t.Fatal("reused ID")
		}
		ids = append(ids, packet.ID)
	}
	for _, bad := range []p2p.Msg{
		wireMsg(t, BlockHeadersMsg, []any{ids[1], []common.Hash{}}),
		wireMsg(t, BlockHeadersMsg, []any{uint64(888), []common.Hash{}}),
		wireMsg(t, BlockHeadersMsg, []common.Hash{}),
		wireMsg(t, BlockHeadersMsg, []any{ids[0], []common.Hash{{1}, {2}}}),
		wireMsg(t, GetBlockBodiesMsg, []any{uint64(1), []common.Hash{}, true}),
	} {
		if _, _, err := left.unwrap(&bad); err == nil {
			t.Fatal("accepted malformed, oversized or unrequested response")
		}
	}
	for i, code := range []uint64{PooledTransactionsMsg, ReceiptsMsg, NodeDataMsg, BlockBodiesMsg} {
		id := ids[len(ids)-1-i]
		msg := wireMsg(t, code, []any{id, []common.Hash{}})
		if got, _, err := left.unwrap(&msg); err != nil || got != id {
			t.Fatal("failed out-of-order response", code, err)
		}
		dup := wireMsg(t, code, []any{id, []common.Hash{}})
		if _, _, err := left.unwrap(&dup); err == nil {
			t.Fatal("accepted duplicate response")
		}
	}
	for _, version := range []int{67, 68, 69} {
		p, _ := wirePeers(t, version, wirePool{})
		if p.RequestNodeData(nil) == nil || p.SendNodeData(1, nil) == nil {
			t.Fatal("sent obsolete node data")
		}
		for _, code := range []uint64{GetNodeDataMsg, NodeDataMsg} {
			msg := wireMsg(t, code, []any{uint64(1), []common.Hash{}})
			if _, _, err := p.unwrap(&msg); err == nil {
				t.Fatal("accepted obsolete node data")
			}
		}
	}
}

func TestEthRangeAndWork(t *testing.T) {
	left, right := wirePeers(t, 69, wirePool{})
	peers := newPeerSet()
	if err := peers.Register(right, func(string) {}); err != nil {
		t.Fatal(err)
	}
	defer peers.Unregister(right.id)
	left.td = big.NewInt(456)
	left.head = common.Hash{1}
	update := blockRange{10, 42, common.Hash{2}}
	peers.announceRange(update)
	pm := new(ProtocolManager)
	if err := pm.handleMsg(left); err != nil {
		t.Fatal(err)
	}
	info := left.Info()
	if *info.BlockRange != update || info.Difficulty.Int64() != 456 || info.Head != (common.Hash{1}).Hex() {
		t.Fatal("range update changed PoW head")
	}
	for _, bad := range []blockRange{{43, 42, common.Hash{1}}, {0, 1, common.Hash{}}} {
		go p2p.Send(right.rw, BlockRangeUpdateMsg, &bad)
		if pm.handleMsg(left) == nil {
			t.Fatal("accepted invalid range")
		}
	}
	genesis := common.Hash{9}
	status := statusData69{ProtocolVersion: 69, NetworkID: 16166, Genesis: genesis, LatestBlock: 1, LatestBlockHash: common.Hash{1}}
	go func() {
		p2p.Send(right.rw, StatusMsg, &status)
		p2p.Send(right.rw, PoWHeadMsg, &powHead{common.Hash{2}, big.NewInt(456)})
	}()
	if err := left.readStatus(16166, new(statusData), new(blockRange), genesis, func(forkid.ID) error { return nil }); err == nil {
		t.Fatal("accepted TD for a different block")
	}
}

func TestEthInvalidMetadata(t *testing.T) {
	p, _ := wirePeers(t, eth68, wirePool{})
	for _, packet := range []txAnnouncements68{
		{[]byte{2}, nil, []common.Hash{{1}}},
		{[]byte{3}, []uint32{80}, []common.Hash{{1}}},
		{[]byte{1}, []uint32{0}, []common.Hash{{1}}},
		{[]byte{2, 2}, []uint32{80, 81}, []common.Hash{{1}, {1}}},
	} {
		if _, err := p.readTxAnnouncements(wireMsg(t, NewPooledTransactionHashesMsg, packet)); err == nil {
			t.Fatal("accepted invalid metadata")
		}
	}
	for _, receipt := range []receipt69{{Type: 3}, {PostStateOrStatus: []byte{0}}} {
		if _, err := decodeReceipts(69, wireMsg(t, ReceiptsMsg, [][]receipt69{{receipt}})); err == nil {
			t.Fatal("accepted invalid receipt")
		}
	}
}

func TestEthCandidatePropagation(t *testing.T) {
	candidate := types.NewCandidate(common.Hash{1}, big.NewInt(325000), 100, 400000, nil, []byte{127, 0, 0, 1}, "public", "coinbase", 7100)
	for _, v := range ProtocolVersions {
		left, right := wirePeers(t, int(v), wirePool{})
		done := make(chan error, 1)
		go func() { done <- right.SendCandidate(candidate) }()
		msg, err := left.rw.ReadMsg()
		if err != nil || msg.Code != 0x0b {
			t.Fatal("missing candidate", v, err)
		}
		var got types.Candidate
		if err := msg.Decode(&got); err != nil || got.Hash() != candidate.Hash() {
			t.Fatal("candidate changed", v, err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}
