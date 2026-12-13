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

package eth

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"

	mapset "github.com/deckarep/golang-set"
	lru "github.com/hashicorp/golang-lru"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core/forkid"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/log"
	"github.com/cypherium/cypher/p2p"
	"github.com/cypherium/cypher/rlp"
)

var (
	errClosed            = errors.New("peer set is closed")
	errAlreadyRegistered = errors.New("peer is already registered")
	errNotRegistered     = errors.New("peer is not registered")
)

const (
	maxKnownTxs    = 32768 // Maximum transactions hashes to keep in the known list (prevent DOS)
	maxKnownBlocks = 1024  // Maximum block hashes to keep in the known list (prevent DOS)

	// maxQueuedTxs is the maximum number of transactions to queue up before dropping
	// older broadcasts.
	maxQueuedTxs = 4096

	// maxQueuedTxAnns is the maximum number of transaction announcements to queue up
	// before dropping older announcements.
	maxQueuedTxAnns = 4096

	// maxQueuedBlocks is the maximum number of block propagations to queue up before
	// dropping broadcasts. There's not much point in queueing stale blocks, so a few
	// that might cover uncles should be enough.
	maxQueuedBlocks = 4

	// maxQueuedBlockAnns is the maximum number of block announcements to queue up before
	// dropping broadcasts. Similarly to block propagations, there's no point to queue
	// above some healthy uncle limit, so use that.
	maxQueuedBlockAnns = 4

	handshakeTimeout   = 5 * time.Second
	maxKnownCandidates = 512 // Maximum candidate hashes to keep in the known list (prevent DOS)
	maxQueueCandidates = 2

	maxBadCandidatesAllowed = 8
)

// max is a helper function which returns the larger of the two given integers.
func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// PeerInfo represents a short summary of the Ethereum sub-protocol metadata known
// about a connected peer.
type PeerInfo struct {
	BlockRange *blockRange `json:"blockRange,omitempty"`
	Version    int         `json:"version"`    // Ethereum protocol version negotiated
	Difficulty *big.Int    `json:"difficulty"` // Total difficulty of the peer's blockchain
	Head       string      `json:"head"`       // SHA3 hash of the peer's best owned block
}

// propEvent is a block propagation, waiting for its turn in the broadcast queue.
type propEvent struct {
	block *types.Block
	td    *big.Int
}

type peer struct {
	id string

	*p2p.Peer
	rw p2p.MsgReadWriter

	version       int // Protocol version negotiated
	requestMu     sync.Mutex
	nextRequestID uint64
	requests      map[uint64]pendingRequest
	syncDrop      *time.Timer // Timed connection dropper if sync progress isn't validated in time

	served       blockRange // History advertised by this peer, protected by lock
	queuedRanges chan blockRange
	head         common.Hash
	td           *big.Int
	lock         sync.RWMutex

	knownBlocks     mapset.Set        // Set of block hashes known to be known by this peer
	queuedBlocks    chan *propEvent   // Queue of blocks to broadcast to the peer
	queuedBlockAnns chan *types.Block // Queue of blocks to announce to the peer

	announcedTxs *lru.Cache                           // Bounded eth/68+ metadata, accessed by the peer reader
	knownTxs     mapset.Set                           // Set of transaction hashes known to be known by this peer
	txBroadcast  chan []common.Hash                   // Channel used to queue transaction propagation requests
	txAnnounce   chan []common.Hash                   // Channel used to queue transaction announcement requests
	getPooledTx  func(common.Hash) *types.Transaction // Callback used to retrieve transaction from txpool

	term             chan struct{}         // Termination channel to stop the broadcaster
	knownCandidates  mapset.Set            // Set of candidates hashs known to be known by this peer
	queuedCandidates chan *types.Candidate // Queue of candidate to broadcast to the peer
	badCandidate     int
}

func newPeer(version int, p *p2p.Peer, rw p2p.MsgReadWriter, getPooledTx func(hash common.Hash) *types.Transaction) *peer {
	var announced *lru.Cache
	if version >= eth68 {
		announced, _ = lru.New(maxQueuedTxAnns)
	}
	return &peer{
		announcedTxs:     announced,
		Peer:             p,
		requests:         make(map[uint64]pendingRequest),
		rw:               rw,
		version:          version,
		id:               fmt.Sprintf("%x", p.ID().Bytes()[:8]),
		knownTxs:         mapset.NewSet(),
		knownBlocks:      mapset.NewSet(),
		queuedBlocks:     make(chan *propEvent, maxQueuedBlocks),
		queuedRanges:     make(chan blockRange, 1),
		queuedBlockAnns:  make(chan *types.Block, maxQueuedBlockAnns),
		txBroadcast:      make(chan []common.Hash),
		txAnnounce:       make(chan []common.Hash),
		getPooledTx:      getPooledTx,
		term:             make(chan struct{}),
		queuedCandidates: make(chan *types.Candidate, maxQueueCandidates),

		knownCandidates: mapset.NewSet(),
		badCandidate:    0,
	}
}

// broadcastBlocks is a write loop that multiplexes blocks and block accouncements
// to the remote peer. The goal is to have an async writer that does not lock up
// node internals and at the same time rate limits queued data.
func (p *peer) broadcastBlocks(removePeer func(string)) {
	for {
		select {
		case update := <-p.queuedRanges:
			if err := p2p.Send(p.rw, BlockRangeUpdateMsg, &update); err != nil {
				removePeer(p.id)
				return
			}
		case prop := <-p.queuedBlocks:
			if err := p.SendNewBlock(prop.block, prop.td); err != nil {
				removePeer(p.id)
				return
			}
			p.Log().Trace("Propagated block", "number", prop.block.Number(), "hash", prop.block.Hash(), "td", prop.td)

		case block := <-p.queuedBlockAnns:
			if err := p.SendNewBlockHashes([]common.Hash{block.Hash()}, []uint64{block.NumberU64()}); err != nil {
				removePeer(p.id)
				return
			}
			p.Log().Trace("Announced block", "number", block.Number(), "hash", block.Hash())

		case <-p.term:
			return
		}
	}
}

// broadcastTransactions is a write loop that schedules transaction broadcasts
// to the remote peer. The goal is to have an async writer that does not lock up
// node internals and at the same time rate limits queued data.
func (p *peer) broadcastTransactions(removePeer func(string)) {
	var (
		queue []common.Hash         // Queue of hashes to broadcast as full transactions
		done  chan struct{}         // Non-nil if background broadcaster is running
		fail  = make(chan error, 1) // Channel used to receive network error
	)
	for {
		// If there's no in-flight broadcast running, check if a new one is needed
		if done == nil && len(queue) > 0 {
			// Pile transaction until we reach our allowed network limit
			var (
				hashes []common.Hash
				txs    []*types.Transaction
				size   common.StorageSize
			)
			for i := 0; i < len(queue) && size < txsyncPackSize; i++ {
				if tx := p.getPooledTx(queue[i]); tx != nil {
					txs = append(txs, tx)
					size += tx.Size()
				}
				hashes = append(hashes, queue[i])
			}
			queue = queue[:copy(queue, queue[len(hashes):])]

			// If there's anything available to transfer, fire up an async writer
			if len(txs) > 0 {
				done = make(chan struct{})
				go func() {
					if err := p.sendTransactions(txs); err != nil {
						fail <- err
						return
					}
					close(done)
					p.Log().Trace("Sent transactions", "count", len(txs))
				}()
			}
		}
		// Transfer goroutine may or may not have been started, listen for events
		select {
		case hashes := <-p.txBroadcast:
			// New batch of transactions to be broadcast, queue them (with cap)
			queue = append(queue, hashes...)
			if len(queue) > maxQueuedTxs {
				// Fancy copy and resize to ensure buffer doesn't grow indefinitely
				queue = queue[:copy(queue, queue[len(queue)-maxQueuedTxs:])]
			}

		case <-done:
			done = nil

		case <-fail:
			removePeer(p.id)
			return

		case <-p.term:
			return
		}
	}
}

// announceTransactions is a write loop that schedules transaction broadcasts
// to the remote peer. The goal is to have an async writer that does not lock up
// node internals and at the same time rate limits queued data.
func (p *peer) announceTransactions(removePeer func(string)) {
	var (
		queue []common.Hash         // Queue of hashes to announce as transaction stubs
		done  chan struct{}         // Non-nil if background announcer is running
		fail  = make(chan error, 1) // Channel used to receive network error
	)
	for {
		// If there's no in-flight announce running, check if a new one is needed
		if done == nil && len(queue) > 0 {
			// Pile transaction hashes until we reach our allowed network limit
			var (
				hashes  []common.Hash
				pending []common.Hash
				size    common.StorageSize
			)
			for i := 0; i < len(queue) && size < txsyncPackSize; i++ {
				if p.getPooledTx(queue[i]) != nil {
					pending = append(pending, queue[i])
					size += common.HashLength
				}
				hashes = append(hashes, queue[i])
			}
			queue = queue[:copy(queue, queue[len(hashes):])]

			// If there's anything available to transfer, fire up an async writer
			if len(pending) > 0 {
				done = make(chan struct{})
				go func() {
					if err := p.sendPooledTransactionHashes(pending); err != nil {
						fail <- err
						return
					}
					close(done)
					p.Log().Trace("Sent transaction announcements", "count", len(pending))
				}()
			}
		}
		// Transfer goroutine may or may not have been started, listen for events
		select {
		case hashes := <-p.txAnnounce:
			// New batch of transactions to be broadcast, queue them (with cap)
			queue = append(queue, hashes...)
			if len(queue) > maxQueuedTxAnns {
				// Fancy copy and resize to ensure buffer doesn't grow indefinitely
				queue = queue[:copy(queue, queue[len(queue)-maxQueuedTxAnns:])]
			}

		case <-done:
			done = nil

		case <-fail:
			removePeer(p.id)
			return

		case <-p.term:
			return
		}
	}
}

func (p *peer) broadcastCandidates(removePeer func(string)) {
	for {
		select {
		case candidate := <-p.queuedCandidates:
			if err := p.SendCandidate(candidate); err != nil {
				log.Error("broadcastCandidates", "error", err)
				removePeer(p.id)
				return
			}
			p.Log().Trace("Propagated Candidate", "number", candidate.KeyCandidate.Number, "hash", candidate.Hash())

		case <-p.term:
			return
		}
	}
}

// close signals the broadcast goroutine to terminate.
func (p *peer) close() {
	close(p.term)
}

// Info gathers and returns a collection of metadata known about a peer.
func (p *peer) Info() *PeerInfo {
	p.lock.RLock()
	defer p.lock.RUnlock()
	info := &PeerInfo{Version: p.version, Difficulty: new(big.Int).Set(p.td), Head: p.head.Hex()}
	if p.version >= eth69 {
		served := p.served
		info.BlockRange = &served
	}
	return info
}

// EarliestBlock reports the lower bound for body and receipt requests.
// The upper bound can lag an announced head by up to 32 blocks.
func (p *peer) EarliestBlock() uint64 {
	p.lock.RLock()
	defer p.lock.RUnlock()
	return p.served.EarliestBlock
}

// Head retrieves a copy of the current head hash and total difficulty of the
// peer.
func (p *peer) Head() (hash common.Hash, td *big.Int) {
	p.lock.RLock()
	defer p.lock.RUnlock()

	copy(hash[:], p.head[:])
	return hash, new(big.Int).Set(p.td)
}

// SetHead updates the head hash and total difficulty of the peer.
func (p *peer) SetHead(hash common.Hash, td *big.Int) {
	p.lock.Lock()
	defer p.lock.Unlock()

	copy(p.head[:], hash[:])
	p.td.Set(td)
}

// MarkBlock marks a block as known for the peer, ensuring that the block will
// never be propagated to this particular peer.
func (p *peer) MarkBlock(hash common.Hash) {
	// If we reached the memory allowance, drop a previously known block hash
	for p.knownBlocks.Cardinality() >= maxKnownBlocks {
		p.knownBlocks.Pop()
	}
	p.knownBlocks.Add(hash)
}

// MarkTransaction marks a transaction as known for the peer, ensuring that it
// will never be propagated to this particular peer.
func (p *peer) MarkTransaction(hash common.Hash) {
	// If we reached the memory allowance, drop a previously known transaction hash
	for p.knownTxs.Cardinality() >= maxKnownTxs {
		p.knownTxs.Pop()
	}
	p.knownTxs.Add(hash)
}

func (p *peer) MarkCandidate(hash common.Hash) {
	// If we reached the memory allowance, drop a previously known transaction hash
	for p.knownCandidates.Cardinality() >= maxKnownCandidates {
		p.knownCandidates.Pop()
	}
	p.knownCandidates.Add(hash)
}

func (p *peer) MarkBadCandidate() bool {
	p.badCandidate += 1
	if p.badCandidate >= maxBadCandidatesAllowed {
		return true
	}

	return false
}

// SendTransactions64 sends transactions to the peer and includes the hashes
// in its transaction hash set for future reference.
//
// This method is legacy support for initial transaction exchange in eth/64 and
// prior. For eth/65 and higher use SendPooledTransactionHashes.
func (p *peer) SendTransactions64(txs types.Transactions) error {
	return p.sendTransactions(txs)
}

// sendTransactions sends transactions to the peer and includes the hashes
// in its transaction hash set for future reference.
//
// This method is a helper used by the async transaction sender. Don't call it
// directly as the queueing (memory) and transmission (bandwidth) costs should
// not be managed directly.
func (p *peer) sendTransactions(txs types.Transactions) error {
	// Mark all the transactions as known, but ensure we don't overflow our limits
	for p.knownTxs.Cardinality() > max(0, maxKnownTxs-len(txs)) {
		p.knownTxs.Pop()
	}
	for _, tx := range txs {
		p.knownTxs.Add(tx.Hash())
	}
	return p2p.Send(p.rw, TransactionMsg, txs)
}

// AsyncSendTransactions queues a list of transactions (by hash) to eventually
// propagate to a remote peer. The number of pending sends are capped (new ones
// will force old sends to be dropped)
func (p *peer) AsyncSendTransactions(hashes []common.Hash) {
	select {
	case p.txBroadcast <- hashes:
		// Mark all the transactions as known, but ensure we don't overflow our limits
		for p.knownTxs.Cardinality() > max(0, maxKnownTxs-len(hashes)) {
			p.knownTxs.Pop()
		}
		for _, hash := range hashes {
			p.knownTxs.Add(hash)
		}
	case <-p.term:
		p.Log().Debug("Dropping transaction propagation", "count", len(hashes))
	}
}

// sendPooledTransactionHashes sends transaction hashes to the peer and includes
// them in its transaction hash set for future reference.
//
// This method is a helper used by the async transaction announcer. Don't call it
// directly as the queueing (memory) and transmission (bandwidth) costs should
// not be managed directly.
func (p *peer) sendPooledTransactionHashes(hashes []common.Hash) error {
	// Mark all the transactions as known, but ensure we don't overflow our limits
	for p.knownTxs.Cardinality() > max(0, maxKnownTxs-len(hashes)) {
		p.knownTxs.Pop()
	}
	for _, hash := range hashes {
		p.knownTxs.Add(hash)
	}
	if p.version < eth68 {
		return p2p.Send(p.rw, NewPooledTransactionHashesMsg, hashes)
	}
	var packet txAnnouncements68
	for _, hash := range hashes {
		tx := p.getPooledTx(hash)
		if tx == nil || !supportedTxType(tx.Type()) {
			continue // The transaction may have been evicted while queued.
		}
		packet.Types = append(packet.Types, tx.Type())
		packet.Sizes = append(packet.Sizes, uint32(tx.Size()))
		packet.Hashes = append(packet.Hashes, hash)
	}
	if len(packet.Hashes) == 0 {
		return nil
	}
	return p2p.Send(p.rw, NewPooledTransactionHashesMsg, &packet)
}

func (p *peer) readTxAnnouncements(msg p2p.Msg) ([]common.Hash, error) {
	if p.version < eth68 {
		var hashes []common.Hash
		err := msg.Decode(&hashes)
		return hashes, err
	}
	// A hash, a type byte and a uint32 use at most 39 bytes plus list headers.
	if msg.Size > 40*maxQueuedTxAnns {
		return nil, errors.New("oversized transaction announcements")
	}
	var packet txAnnouncements68
	if err := msg.Decode(&packet); err != nil {
		return nil, err
	}
	n := len(packet.Hashes)
	if n == 0 || n > maxQueuedTxAnns || n != len(packet.Sizes) || n != len(packet.Types) {
		return nil, errors.New("invalid transaction announcement lengths")
	}
	for i, hash := range packet.Hashes {
		meta := txMetadata{packet.Types[i], packet.Sizes[i]}
		if meta.size == 0 || meta.size > protocolMaxMsgSize || !supportedTxType(meta.kind) {
			return nil, fmt.Errorf("invalid transaction announcement at %d", i)
		}
		if old, exists, _ := p.announcedTxs.PeekOrAdd(hash, meta); exists && old != meta {
			return nil, errors.New("conflicting transaction announcement")
		}
	}
	return packet.Hashes, nil
}

// AsyncSendPooledTransactionHashes queues a list of transactions hashes to eventually
// announce to a remote peer.  The number of pending sends are capped (new ones
// will force old sends to be dropped)
func (p *peer) AsyncSendPooledTransactionHashes(hashes []common.Hash) {
	select {
	case p.txAnnounce <- hashes:
		// Mark all the transactions as known, but ensure we don't overflow our limits
		for p.knownTxs.Cardinality() > max(0, maxKnownTxs-len(hashes)) {
			p.knownTxs.Pop()
		}
		for _, hash := range hashes {
			p.knownTxs.Add(hash)
		}
	case <-p.term:
		p.Log().Debug("Dropping transaction announcement", "count", len(hashes))
	}
}

// SendPooledTransactionsRLP sends requested transactions to the peer and adds the
// hashes in its transaction hash set for future reference.
//
// Note, the method assumes the hashes are correct and correspond to the list of
// transactions being sent.
func (p *peer) SendPooledTransactionsRLP(id uint64, hashes []common.Hash, txs []rlp.RawValue) error {
	// Mark all the transactions as known, but ensure we don't overflow our limits
	for p.knownTxs.Cardinality() > max(0, maxKnownTxs-len(hashes)) {
		p.knownTxs.Pop()
	}
	for _, hash := range hashes {
		p.knownTxs.Add(hash)
	}
	return p.respond(PooledTransactionsMsg, id, txs)
}

// SendNewBlockHashes announces the availability of a number of blocks through
// a hash notification.
func (p *peer) SendNewBlockHashes(hashes []common.Hash, numbers []uint64) error {
	// Mark all the block hashes as known, but ensure we don't overflow our limits
	for p.knownBlocks.Cardinality() > max(0, maxKnownBlocks-len(hashes)) {
		p.knownBlocks.Pop()
	}
	for _, hash := range hashes {
		p.knownBlocks.Add(hash)
	}
	request := make(newBlockHashesData, len(hashes))
	for i := 0; i < len(hashes); i++ {
		request[i].Hash = hashes[i]
		request[i].Number = numbers[i]
	}
	return p2p.Send(p.rw, NewBlockHashesMsg, request)
}

// SendCandidates sends candidates to the peer and includes the hashes
// in its candidate hash set for future reference.
func (p *peer) SendCandidate(candidate *types.Candidate) error {
	p.knownCandidates.Add(candidate.Hash())
	p.Log().Trace("Send candidate to peer", "code", CandidateMsg,
		"peer", p.String(),
		"candidate.number", candidate.KeyCandidate.Number.Uint64(),
		"candidate.hash", candidate.Hash())
	return p2p.Send(p.rw, CandidateMsg, candidate)
}

// AsyncSendCandidates queues list of candidates propagation to a remote
// peer. If the peer's broadcast queue is full, the event is silently dropped.
func (p *peer) AsyncSendCandidate(candidate *types.Candidate) {
	select {
	case p.queuedCandidates <- candidate:
		p.knownCandidates.Add(candidate.Hash())
	default:
	}
}

// AsyncSendNewBlockHash queues the availability of a block for propagation to a
// remote peer. If the peer's broadcast queue is full, the event is silently
// dropped.
func (p *peer) AsyncSendNewBlockHash(block *types.Block) {
	select {
	case p.queuedBlockAnns <- block:
		// Mark all the block hash as known, but ensure we don't overflow our limits
		for p.knownBlocks.Cardinality() >= maxKnownBlocks {
			p.knownBlocks.Pop()
		}
		p.knownBlocks.Add(block.Hash())
	default:
		p.Log().Debug("Dropping block announcement", "number", block.NumberU64(), "hash", block.Hash())
	}
}

// SendNewBlock propagates an entire block to a remote peer.
func (p *peer) SendNewBlock(block *types.Block, td *big.Int) error {
	// Mark all the block hash as known, but ensure we don't overflow our limits
	for p.knownBlocks.Cardinality() >= maxKnownBlocks {
		p.knownBlocks.Pop()
	}
	p.knownBlocks.Add(block.Hash())
	return p2p.Send(p.rw, NewBlockMsg, []interface{}{block, td})
}

// AsyncSendNewBlock queues an entire block for propagation to a remote peer. If
// the peer's broadcast queue is full, the event is silently dropped.
func (p *peer) AsyncSendNewBlock(block *types.Block, td *big.Int) {
	select {
	case p.queuedBlocks <- &propEvent{block: block, td: td}:
		// Mark all the block hash as known, but ensure we don't overflow our limits
		for p.knownBlocks.Cardinality() >= maxKnownBlocks {
			p.knownBlocks.Pop()
		}
		p.knownBlocks.Add(block.Hash())
	default:
		p.Log().Debug("Dropping block propagation", "number", block.NumberU64(), "hash", block.Hash())
	}
}

// Only the five request/response pairs defined by EIP-2481 have envelopes.
// Announcements, block propagation and CandidateMsg retain their own framing.
type requestSource uint8

const (
	downloadRequest requestSource = iota
	fetchRequest
	checkpointRequest
	whitelistRequest
)

type pendingRequest struct {
	code     uint64
	source   requestSource
	deadline time.Time
	limit    uint64
	origin   hashOrNumber
	txs      []common.Hash
}

func (p *peer) request(code uint64, payload any, source requestSource) error {
	if code == GetNodeDataMsg && p.version >= eth67 {
		return errResp(ErrInvalidMsgCode, "eth/%d has no GetNodeData", p.version)
	}
	if p.version < eth66 {
		return p2p.Send(p.rw, code, payload)
	}
	now := time.Now()
	req := pendingRequest{code: code + 1, source: source, deadline: now.Add(2 * time.Minute)}
	switch q := payload.(type) {
	case *getBlockHeadersData:
		req.limit, req.origin = q.Amount, q.Origin
	case []common.Hash:
		req.limit = uint64(len(q))
		if code == GetPooledTransactionsMsg {
			req.txs = append([]common.Hash(nil), q...)
		}
	}
	p.requestMu.Lock()
	if len(p.requests) >= 1024 {
		for id, old := range p.requests {
			if now.After(old.deadline) {
				delete(p.requests, id)
			}
		}
		if len(p.requests) >= 1024 {
			p.requestMu.Unlock()
			return errors.New("too many pending eth requests")
		}
	}
	p.nextRequestID++
	id := p.nextRequestID
	p.requests[id] = req
	p.requestMu.Unlock()
	if err := p2p.SendItems(p.rw, code, id, payload); err != nil {
		p.requestMu.Lock()
		delete(p.requests, id)
		p.requestMu.Unlock()
		return err
	}
	return nil
}

func (p *peer) respond(code, id uint64, payload any) error {
	if code == NodeDataMsg && p.version >= eth67 {
		return errResp(ErrInvalidMsgCode, "eth/%d has no NodeData", p.version)
	}
	if p.version < eth66 {
		return p2p.Send(p.rw, code, payload)
	}
	return p2p.SendItems(p.rw, code, id, payload)
}

// unwrap validates the envelope, consuming an ID only on a matching response.
// The remaining reader contains precisely the payload used by the legacy handlers.
func (p *peer) unwrap(msg *p2p.Msg) (id uint64, req pendingRequest, err error) {
	if p.version < eth66 {
		return
	}
	switch msg.Code {
	case GetNodeDataMsg, NodeDataMsg:
		if p.version >= eth67 {
			return 0, req, errResp(ErrInvalidMsgCode, "eth/%d has no node data messages", p.version)
		}
	case GetBlockHeadersMsg, BlockHeadersMsg, GetBlockBodiesMsg, BlockBodiesMsg,
		GetReceiptsMsg, ReceiptsMsg, GetPooledTransactionsMsg, PooledTransactionsMsg:
	default:
		return
	}
	stream := rlp.NewStream(msg.Payload, uint64(msg.Size))
	n, err := stream.List()
	if err != nil || rlp.ListSize(n) != uint64(msg.Size) {
		return 0, req, errResp(ErrDecode, "invalid request envelope")
	}
	if id, err = stream.Uint(); err != nil {
		return 0, req, errResp(ErrDecode, "invalid request ID: %v", err)
	}
	raw, err := stream.Raw()
	if err != nil || stream.ListEnd() != nil {
		return 0, req, errResp(ErrDecode, "invalid payload for request %d", id)
	}
	list, _, err := rlp.SplitList(raw)
	if err != nil {
		return 0, req, errResp(ErrDecode, "expected list for request %d", id)
	}
	// All paired responses use the even code immediately following the request.
	if msg.Code%2 == 0 {
		p.requestMu.Lock()
		var ok bool
		req, ok = p.requests[id]
		if !ok || req.code != msg.Code || time.Now().After(req.deadline) {
			p.requestMu.Unlock()
			return 0, req, errResp(ErrDecode, "unexpected response %x for request %d", msg.Code, id)
		}
		delete(p.requests, id)
		p.requestMu.Unlock()
		count, err := rlp.CountValues(list)
		if err != nil || uint64(count) > req.limit {
			return 0, req, errResp(ErrDecode, "invalid response length for request %d", id)
		}
	}
	msg.Payload, msg.Size = bytes.NewReader(raw), uint32(len(raw))
	return id, req, nil
}

// SendBlockHeaders sends a batch of block headers to the remote peer.
func (p *peer) SendBlockHeaders(id uint64, headers []*types.Header) error {
	return p.respond(BlockHeadersMsg, id, headers)
}

// SendBlockBodies sends a batch of block contents to the remote peer.
func (p *peer) SendBlockBodies(id uint64, bodies []*blockBody) error {
	return p.respond(BlockBodiesMsg, id, blockBodiesData(bodies))
}

// SendBlockBodiesRLP sends a batch of block contents to the remote peer from
// an already RLP encoded format.
func (p *peer) SendBlockBodiesRLP(id uint64, bodies []rlp.RawValue) error {
	return p.respond(BlockBodiesMsg, id, bodies)
}

// SendNodeDataRLP sends a batch of arbitrary internal data, corresponding to the
// hashes requested.
func (p *peer) SendNodeData(id uint64, data [][]byte) error {
	return p.respond(NodeDataMsg, id, data)
}

// SendReceiptsRLP sends a batch of transaction receipts, corresponding to the
// ones requested from an already RLP encoded format.
func (p *peer) SendReceiptsRLP(id uint64, receipts []rlp.RawValue) error {
	return p.respond(ReceiptsMsg, id, receipts)
}

// RequestOneHeader is a wrapper around the header query functions to fetch a
// single header. It is used solely by the fetcher.
func (p *peer) RequestOneHeader(hash common.Hash) error {
	//p.Log().Debug("Fetching single header", "hash", hash)
	return p.request(GetBlockHeadersMsg, &getBlockHeadersData{Origin: hashOrNumber{Hash: hash}, Amount: 1}, fetchRequest)
}

// RequestHeadersByHash fetches a batch of blocks' headers corresponding to the
// specified header query, based on the hash of an origin block.
func (p *peer) RequestHeadersByHash(origin common.Hash, amount int, skip int, reverse bool) error {
	//p.Log().Debug("Fetching batch of headers", "count", amount, "fromhash", origin, "skip", skip, "reverse", reverse)
	return p.request(GetBlockHeadersMsg, &getBlockHeadersData{Origin: hashOrNumber{Hash: origin}, Amount: uint64(amount), Skip: uint64(skip), Reverse: reverse}, downloadRequest)
}

// RequestHeadersByNumber fetches a batch of blocks' headers corresponding to the
// specified header query, based on the number of an origin block.
func (p *peer) RequestHeadersByNumber(origin uint64, amount int, skip int, reverse bool) error {
	//p.Log().Debug("Fetching batch of headers", "count", amount, "fromnum", origin, "skip", skip, "reverse", reverse)
	return p.request(GetBlockHeadersMsg, &getBlockHeadersData{Origin: hashOrNumber{Number: origin}, Amount: uint64(amount), Skip: uint64(skip), Reverse: reverse}, downloadRequest)
}

func (p *peer) requestFetchBodies(hashes []common.Hash) error {
	return p.request(GetBlockBodiesMsg, hashes, fetchRequest)
}

// RequestBodies fetches a batch of blocks' bodies corresponding to the hashes
// specified.
func (p *peer) RequestBodies(hashes []common.Hash) error {
	p.Log().Debug("Fetching batch of block bodies", "count", len(hashes))
	return p.request(GetBlockBodiesMsg, hashes, downloadRequest)
}

// RequestNodeData fetches a batch of arbitrary data from a node's known state
// data, corresponding to the specified hashes.
func (p *peer) RequestNodeData(hashes []common.Hash) error {
	//p.Log().Debug("Fetching batch of state data", "count", len(hashes))
	return p.request(GetNodeDataMsg, hashes, downloadRequest)
}

// RequestReceipts fetches a batch of transaction receipts from a remote node.
func (p *peer) RequestReceipts(hashes []common.Hash) error {
	//p.Log().Debug("Fetching batch of receipts", "count", len(hashes))
	return p.request(GetReceiptsMsg, hashes, downloadRequest)
}

// RequestTxs fetches a batch of transactions from a remote node.
func (p *peer) RequestTxs(hashes []common.Hash) error {
	//p.Log().Debug("Fetching batch of transactions", "count", len(hashes))
	return p.request(GetPooledTransactionsMsg, hashes, downloadRequest)
}

// Handshake executes the eth protocol handshake, negotiating version number,
// network IDs, difficulties, head and genesis blocks.
func (p *peer) Handshake(network uint64, td *big.Int, head common.Hash, number uint64, genesis common.Hash, forkID forkid.ID, forkFilter forkid.Filter) error {
	// Send out own handshake in a new thread
	errc := make(chan error, 2)

	var (
		served   blockRange
		status63 statusData63 // safe to read after two values have been received from errc
		status   statusData   // safe to read after two values have been received from errc
	)
	go func() {
		switch {
		case p.version == eth63:
			errc <- p2p.Send(p.rw, StatusMsg, &statusData63{
				ProtocolVersion: uint32(p.version),
				NetworkId:       network,
				TD:              td,
				CurrentBlock:    head,
				GenesisBlock:    genesis,
			})
		case p.version >= eth69:
			err := p2p.Send(p.rw, StatusMsg, &statusData69{
				ProtocolVersion: uint32(p.version), NetworkID: network, Genesis: genesis,
				ForkID: forkID, LatestBlock: number, LatestBlockHash: head,
			})
			if err == nil {
				err = p2p.Send(p.rw, PoWHeadMsg, &powHead{Hash: head, TD: td})
			}
			errc <- err
		case p.version >= eth64:
			errc <- p2p.Send(p.rw, StatusMsg, &statusData{
				ProtocolVersion: uint32(p.version),
				NetworkID:       network,
				TD:              td,
				Head:            head,
				Genesis:         genesis,
				ForkID:          forkID,
			})
		default:
			panic(fmt.Sprintf("unsupported eth protocol version: %d", p.version))
		}
	}()
	go func() {
		switch {
		case p.version == eth63:
			errc <- p.readStatusLegacy(network, &status63, genesis)
		case p.version >= eth64:
			errc <- p.readStatus(network, &status, &served, genesis, forkFilter)
		default:
			panic(fmt.Sprintf("unsupported eth protocol version: %d", p.version))
		}
	}()
	timeout := time.NewTimer(handshakeTimeout)
	defer timeout.Stop()
	for i := 0; i < 2; i++ {
		select {
		case err := <-errc:
			if err != nil {
				return err
			}
		case <-timeout.C:
			return p2p.DiscReadTimeout
		}
	}
	switch {
	case p.version == eth63:
		p.td, p.head = status63.TD, status63.CurrentBlock
	case p.version >= eth64:
		p.td, p.head, p.served = status.TD, status.Head, served
	default:
		panic(fmt.Sprintf("unsupported eth protocol version: %d", p.version))
	}
	return nil
}

func (p *peer) readStatusLegacy(network uint64, status *statusData63, genesis common.Hash) error {
	msg, err := p.rw.ReadMsg()
	if err != nil {
		return err
	}
	if msg.Code != StatusMsg {
		return errResp(ErrNoStatusMsg, "first msg has code %x (!= %x)", msg.Code, StatusMsg)
	}
	if msg.Size > protocolMaxMsgSize {
		return errResp(ErrMsgTooLarge, "%v > %v", msg.Size, protocolMaxMsgSize)
	}
	// Decode the handshake and make sure everything matches
	if err := msg.Decode(&status); err != nil {
		return errResp(ErrDecode, "msg %v: %v", msg, err)
	}
	if status.GenesisBlock != genesis {
		return errResp(ErrGenesisMismatch, "%x (!= %x)", status.GenesisBlock[:8], genesis[:8])
	}
	if status.NetworkId != network {
		return errResp(ErrNetworkIDMismatch, "%d (!= %d)", status.NetworkId, network)
	}
	if int(status.ProtocolVersion) != p.version {
		return errResp(ErrProtocolVersionMismatch, "%d (!= %d)", status.ProtocolVersion, p.version)
	}
	return nil
}

func (p *peer) readStatus(network uint64, status *statusData, served *blockRange, genesis common.Hash, forkFilter forkid.Filter) error {
	msg, err := p.rw.ReadMsg()
	if err != nil {
		return err
	}
	if msg.Code != StatusMsg {
		return errResp(ErrNoStatusMsg, "first msg has code %x (!= %x)", msg.Code, StatusMsg)
	}
	if msg.Size > protocolMaxMsgSize {
		return errResp(ErrMsgTooLarge, "%v > %v", msg.Size, protocolMaxMsgSize)
	}
	// Decode the handshake and make sure everything matches
	defer msg.Discard()
	if p.version >= eth69 {
		var wire statusData69
		if err := msg.Decode(&wire); err != nil {
			return errResp(ErrDecode, "status: %v", err)
		}
		*served = blockRange{wire.EarliestBlock, wire.LatestBlock, wire.LatestBlockHash}
		if err := served.validate(); err != nil {
			return err
		}
		if served.LatestBlock == 0 && served.LatestBlockHash != genesis {
			return errResp(ErrGenesisMismatch, "wrong genesis head")
		}
		status.ProtocolVersion, status.NetworkID = wire.ProtocolVersion, wire.NetworkID
		status.Genesis, status.ForkID, status.Head = wire.Genesis, wire.ForkID, wire.LatestBlockHash
	} else if err := msg.Decode(status); err != nil {
		return errResp(ErrDecode, "msg %v: %v", msg, err)
	}
	if status.NetworkID != network {
		return errResp(ErrNetworkIDMismatch, "%d (!= %d)", status.NetworkID, network)
	}
	if int(status.ProtocolVersion) != p.version {
		return errResp(ErrProtocolVersionMismatch, "%d (!= %d)", status.ProtocolVersion, p.version)
	}
	if status.Genesis != genesis {
		return errResp(ErrGenesisMismatch, "%x (!= %x)", status.Genesis, genesis)
	}
	if err := forkFilter(status.ForkID); err != nil {
		return errResp(ErrForkIDRejected, "%v", err)
	}
	if p.version >= eth69 {
		msg, err := p.rw.ReadMsg()
		if err != nil {
			return err
		}
		defer msg.Discard()
		if msg.Code != PoWHeadMsg || msg.Size > 128 {
			return errResp(ErrDecode, "expected Cypherium PoW head")
		}
		var work powHead
		if err := msg.Decode(&work); err != nil || work.Hash != status.Head || work.TD == nil || work.TD.BitLen() > 100 {
			return errResp(ErrDecode, "invalid Cypherium PoW head")
		}
		status.TD = work.TD
	}
	return nil
}

// String implements fmt.Stringer.
func (p *peer) String() string {
	return fmt.Sprintf("Peer %s [%s]", p.id,
		fmt.Sprintf("eth/%2d", p.version),
	)
}

// peerSet represents the collection of active peers currently participating in
// the Ethereum sub-protocol.
type peerSet struct {
	peers  map[string]*peer
	lock   sync.RWMutex
	closed bool
}

// newPeerSet creates a new peer set to track the active participants.
func newPeerSet() *peerSet {
	return &peerSet{
		peers: make(map[string]*peer),
	}
}

// announceRange publishes availability only. A height is never a substitute
// for the TD used by the downloader and NewBlock propagation.
func (ps *peerSet) announceRange(update blockRange) {
	ps.lock.RLock()
	defer ps.lock.RUnlock()
	for _, p := range ps.peers {
		if p.version >= eth69 {
			select {
			case p.queuedRanges <- update:
			default:
			}
		}
	}
}

// Register injects a new peer into the working set, or returns an error if the
// peer is already known. If a new peer it registered, its broadcast loop is also
// started.
func (ps *peerSet) Register(p *peer, removePeer func(string)) error {
	ps.lock.Lock()
	defer ps.lock.Unlock()

	if ps.closed {
		return errClosed
	}
	if _, ok := ps.peers[p.id]; ok {
		return errAlreadyRegistered
	}
	ps.peers[p.id] = p

	go p.broadcastBlocks(removePeer)
	go p.broadcastTransactions(removePeer)
	if p.version >= eth65 {
		go p.announceTransactions(removePeer)
	}
	go p.broadcastCandidates(removePeer)
	return nil
}

// Unregister removes a remote peer from the active set, disabling any further
// actions to/from that particular entity.
func (ps *peerSet) Unregister(id string) error {
	ps.lock.Lock()
	defer ps.lock.Unlock()

	p, ok := ps.peers[id]
	if !ok {
		return errNotRegistered
	}
	delete(ps.peers, id)
	p.close()

	return nil
}

// Peer retrieves the registered peer with the given id.
func (ps *peerSet) Peer(id string) *peer {
	ps.lock.RLock()
	defer ps.lock.RUnlock()

	return ps.peers[id]
}

// Len returns if the current number of peers in the set.
func (ps *peerSet) Len() int {
	ps.lock.RLock()
	defer ps.lock.RUnlock()

	return len(ps.peers)
}

// PeersWithoutBlock retrieves a list of peers that do not have a given block in
// their set of known hashes.
func (ps *peerSet) PeersWithoutBlock(hash common.Hash) []*peer {
	ps.lock.RLock()
	defer ps.lock.RUnlock()

	list := make([]*peer, 0, len(ps.peers))
	for _, p := range ps.peers {
		if !p.knownBlocks.Contains(hash) {
			list = append(list, p)
		}
	}
	return list
}

// PeersWithoutTx retrieves a list of peers that do not have a given transaction
// in their set of known hashes.
func (ps *peerSet) PeersWithoutTx(hash common.Hash) []*peer {
	ps.lock.RLock()
	defer ps.lock.RUnlock()

	list := make([]*peer, 0, len(ps.peers))
	for _, p := range ps.peers {
		if !p.knownTxs.Contains(hash) {
			list = append(list, p)
		}
	}
	return list
}

// PeersWithoutCandidate retrieves a list of peers that do not have a given candidate
// in their set of knownrunl hashes.
func (ps *peerSet) PeersWithoutCandidate(hash common.Hash) []*peer {
	ps.lock.RLock()
	defer ps.lock.RUnlock()

	list := make([]*peer, 0, len(ps.peers))
	for _, p := range ps.peers {
		if !p.knownCandidates.Contains(hash) {
			list = append(list, p)
		}
	}
	return list
}

// BestPeer retrieves the known peer with the currently highest total difficulty.
func (ps *peerSet) BestPeer() *peer {
	ps.lock.RLock()
	defer ps.lock.RUnlock()

	var (
		bestPeer *peer
		bestTd   *big.Int
	)
	for _, p := range ps.peers {
		if _, td := p.Head(); bestPeer == nil || td.Cmp(bestTd) > 0 {
			bestPeer, bestTd = p, td
		}
	}
	return bestPeer
}

// Close disconnects all peers.
// No new peers can be registered after Close has returned.
func (ps *peerSet) Close() {
	ps.lock.Lock()
	defer ps.lock.Unlock()

	for _, p := range ps.peers {
		p.Disconnect(p2p.DiscQuitting)
	}
	ps.closed = true
}
