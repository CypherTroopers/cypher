// Copyright 2017 The cypherBFT Authors
// This file is part of the cypherBFT library.
//
// The cypherBFT library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The cypherBFT library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the cypherBFT library. If not, see <http://www.gnu.org/licenses/>.

package reconfig

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/crypto/bls"
	"github.com/cypherium/cypher/event"
	"github.com/cypherium/cypher/log"
	"github.com/cypherium/cypher/metrics"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
	"github.com/cypherium/cypher/rnet/network"
)

type committeeInfo struct {
	Committee *bftview.Committee
	KeyHash   common.Hash
	KeyNumber uint64
}
type bestCandidateInfo struct {
	Node      *common.Cnode
	KeyHash   common.Hash
	KeyNumber uint64
}
type rnetCredentials struct {
	bls      *bls.SecretKey
	public   []byte
	pq       *mldsa.PrivateKey
	pqPublic []byte
}

type rnetRoster struct {
	hash      common.Hash
	committee *bftview.Committee
	members   []network.PQAuthMember
}

type cachedCommitteeInfo struct {
	keyHash   common.Hash
	keyNumber uint64
	committee *bftview.Committee
	node      *common.Cnode
}
type committeeMsg struct {
	sid   *network.ServerIdentity
	cinfo *committeeInfo
	best  *bestCandidateInfo
}
type hotstuffMsg struct {
	sid   *network.ServerIdentity
	lastN uint64
	hMsg  *hotstuff.HotstuffMessage
}

type networkMsg struct {
	MsgFlag uint32
	Hmsg    *hotstuff.HotstuffMessage
	Cmsg    *committeeInfo
	Bmsg    *bestCandidateInfo
}

func (msg *networkMsg) GetCommittee() *bftview.Committee {
	var mb *bftview.Committee
	if msg.Cmsg != nil {
		mb = bftview.LoadMember(msg.Cmsg.KeyNumber, msg.Cmsg.KeyHash, true)
	} else if msg.Bmsg != nil {
		mb = bftview.LoadMember(msg.Bmsg.KeyNumber, msg.Bmsg.KeyHash, true)
	} else if msg.Hmsg != nil {
		mb = bftview.GetCurrentMember()
	}
	return mb
}

// Service work for protcol
type Service struct {
	netService *netService
	bc         *core.BlockChain
	txService  *txService
	kbc        *core.KeyBlockChain
	keyService *keyService
	txPool     *core.TxPool

	protocolMng *hotstuff.HotstuffProtocolManager
	finalityPath string
	rnetKey     atomic.Pointer[rnetCredentials]
	rnetRoster  atomic.Pointer[rnetRoster]

	lastCmInfoMap   map[common.Hash]*cachedCommitteeInfo
	muCommitteeInfo sync.Mutex
	currentView     bftview.View
	waittingView    bftview.View
	lastReqCmNumber uint64
	muCurrentView   sync.Mutex

	replicaView     *bftview.View
	runningState    int32
	startingState   int32
	pendingRetryN   uint64
	lastProposeTime time.Time
	pacetMakerTimer *paceMakerTimer
	requestSync     func()
	muLifecycle     sync.Mutex
	muProtocol      sync.Mutex

	hotstuffMsgQ *common.Queue
	feed1        event.Feed
	msgCh1       chan committeeMsg
	msgSub1      event.Subscription // Subscription for msg event
}

func newService(sName, sIp string, chainConfig *params.ChainConfig, backend *ReconfigBackend) *Service {
	s := new(Service)
	s.netService = newNetService(sName, sIp, chainConfig, backend, s)
	s.txService = newTxService(s, backend, chainConfig)
	s.keyService = newKeyService(s, backend, chainConfig)

	s.bc = backend.BlockChain()
	s.kbc = backend.KeyBlockChain()
	s.txPool = backend.TxPool()
	s.requestSync = backend.RequestSync
	s.finalityPath = backend.pqFinalityPath

	s.lastCmInfoMap = make(map[common.Hash]*cachedCommitteeInfo)

	s.msgCh1 = make(chan committeeMsg, 10)
	s.msgSub1 = s.feed1.Subscribe(s.msgCh1)
	s.hotstuffMsgQ = common.QueueNew()

	s.protocolMng = hotstuff.NewHotstuffProtocolManager(s, nil, nil)
	s.pacetMakerTimer = newPaceMakerTimer(chainConfig, s, backend)

	bftview.SetCommitteeConfig(backend.ChainDb(), backend.KeyBlockChain(), s)
	s.netService.server.Router.SetPQIdentity(s)
	s.netService.server.Router.SetPQAuthActivation(func() bool {
		// Authenticate the first post-fork voting round before its block exists.
		return s.IsPQDefault(s.bc.CurrentBlock().NumberU64() + 1)
	})

	go s.handleHotStuffMsg()
	go s.handleCommitteeMsg()
	return s
}

// OnNewView --------------------------------------------------------------------------
func (s *Service) OnNewView(data []byte, extraes [][]byte) error { //buf is snapshot, //verify repla' block before newview
	view := bftview.DecodeToView(data)
	log.Info("OnNewView..", "txNumber", view.TxNumber, "keyNumber", view.KeyNumber)

	s.muCurrentView.Lock()
	s.replicaView = view
	if view.EqualNoIndex(&s.currentView) {
		s.currentView.LeaderIndex = view.LeaderIndex
		if s.IsPQConsensus(view.TxNumber + 1) {
			s.currentView.NoDone = view.NoDone
		}
	}
	s.muCurrentView.Unlock()

	var bestCandidates []*types.Candidate
	for _, extraD := range extraes {
		if extraD == nil {
			continue
		}
		cand := types.DecodeToCandidate(extraD)
		if cand == nil {
			continue
		}
		bestCandidates = append(bestCandidates, cand)
	}
	s.keyService.setBestCandidate(bestCandidates)
	return nil
}

func (s *Service) CurrentN() uint64 {
	curView := s.GetCurrentView()
	return curView.TxNumber + 1
}

// CurrentState call by hotstuff
func (s *Service) CurrentState() ([]byte, string, uint64) { //recv by onnewview
	curView := s.GetCurrentView()
	leaderID := ""
	mb := bftview.GetCurrentMember()
	if mb != nil {
		leader := mb.List[curView.LeaderIndex]
		//leader := mb.List[0]
		log.Info("CurrentState.NextLeader", "index", curView.LeaderIndex, "ip", leader.Address)
		leaderID = bftview.GetNodeID(leader.Address, leader.Public)
	} else {
		log.Error("CurrentState.NextLeader: can't get current committee!, set dedault")
		s.Committee_Request(curView.KeyNumber, curView.KeyHash)
	}

	log.Info("CurrentState", "TxNumber", curView.TxNumber, "KeyNumber", curView.KeyNumber, "LeaderIndex", curView.LeaderIndex, "NoDone", curView.NoDone)

	return curView.EncodeToBytes(), leaderID, curView.TxNumber + 1
}

// GetExtra call by hotstuff
func (s *Service) GetExtra() []byte {
	best := s.keyService.getBestCandidate(true)
	if best == nil {
		return nil
	}
	return best.EncodeToBytes()
}

// GetPublicKey call by hotstuff
func (s *Service) GetPublicKey() []*bls.PublicKey {
	keyblock := s.kbc.CurrentBlock()
	keyNumber := keyblock.NumberU64()
	c := bftview.LoadMember(keyNumber, keyblock.Hash(), false)
	if c == nil {
		return nil
	}
	return c.ToBlsPublicKeys(keyblock.Hash())
}

func (s *Service) IsPQConsensus(height uint64) bool {
	return s.bc.Config().IsPQConsensus(new(big.Int).SetUint64(height))
}

func (s *Service) IsPQDefault(height uint64) bool {
	return s.bc.Config().IsPQDefault(new(big.Int).SetUint64(height))
}

func (s *Service) STARKQCVerifier(height uint64) hotstuff.STARKQCVerifier {
	if s.bc.Config().IsPQStarkQC(new(big.Int).SetUint64(height)) {
		return s.bc.STARKQCVerifier()
	}
	return nil
}

func (s *Service) STARKQCContextVerifier(height uint64) hotstuff.STARKQCContextVerifier {
	if s.bc.Config().IsPQStarkQC(new(big.Int).SetUint64(height)) {
		return s.bc.STARKQCContextVerifier()
	}
	return nil
}

func (s *Service) STARKQCProver(height uint64) hotstuff.STARKQCProver {
	if s.bc.Config().IsPQStarkQC(new(big.Int).SetUint64(height)) {
		return s.bc.STARKQCProver()
	}
	return nil
}

// PQVoteCommittee resolves keys from the canonical committee committed by
// this view's key block, even if the current view has already advanced.
func (s *Service) PQVoteCommittee(viewState []byte, txHeight uint64) *hotstuff.PQVoteCommittee {
	config := s.bc.Config()
	if !config.IsPQKeyRegistration(new(big.Int).SetUint64(txHeight)) || txHeight == 0 {
		return nil
	}
	view := bftview.DecodeToView(viewState)
	if view == nil || view.TxNumber != txHeight-1 {
		return nil
	}
	keyBlock := s.kbc.GetBlockByNumber(view.KeyNumber)
	if keyBlock == nil || keyBlock.Hash() != view.KeyHash || keyBlock.CommitteeHash() != view.CommitteeHash {
		return nil
	}
	committee := bftview.LoadMember(view.KeyNumber, view.KeyHash, false)
	if committee == nil || view.LeaderIndex >= uint(len(committee.List)) {
		return nil
	}
	keys := make(map[string][]byte, len(committee.List))
	for _, member := range committee.List {
		if member == nil {
			return nil
		}
		blsKey, pqKey, err := bftview.ParseMemberKey(member.Public)
		if err == nil && len(pqKey) != 0 {
			keys[string(blsKey)] = pqKey
		}
	}
	leader, _, err := bftview.ParseMemberKey(committee.List[view.LeaderIndex].Public)
	if err != nil || committee.RlpHash() != keyBlock.CommitteeHash() {
		return nil
	}
	return &hotstuff.PQVoteCommittee{
		Domain:     hotstuff.NewPQVoteDomain(s.bc.Genesis().Hash(), config.ChainID, keyBlock.Hash()),
		PublicKeys: keys,
		LeaderBLS:  leader,
	}
}

// LocalBLS snapshots the signer without taking the consensus locks. A
// HotStuff send may already hold those locks while negotiating the connection.
func (s *Service) LocalBLS() ([]byte, func([]byte) []byte) {
	keys := s.rnetKey.Load()
	if keys == nil {
		return nil, nil
	}
	for _, member := range s.CommitteeBLS() {
		if bytes.Equal(member.PublicKey, keys.public) {
			return keys.public, func(digest []byte) []byte {
				if sig := keys.bls.SignHash(digest); sig != nil {
					return sig.Serialize()
				}
				return nil
			}
		}
	}
	return nil, nil
}

// CommitteeBLS reads a single roster snapshot from the current key block.
func (s *Service) CommitteeBLS() []network.PQMember {
	block := s.kbc.CurrentBlock()
	if block == nil {
		return nil
	}
	committee := bftview.LoadMember(block.NumberU64(), block.Hash(), false)
	if committee == nil {
		return nil
	}
	members := make([]network.PQMember, 0, len(committee.List))
	for _, member := range committee.List {
		if member == nil {
			continue
		}
		if public, _, err := bftview.ParseMemberKey(member.Public); err == nil {
			members = append(members, network.PQMember{Address: member.Address, PublicKey: public})
		}
	}
	return members
}

func (s *Service) LocalMLDSA() ([]byte, []byte, *mldsa.PrivateKey) {
	keys := s.rnetKey.Load()
	if keys == nil {
		return nil, nil, nil
	}
	return keys.public, keys.pqPublic, keys.pq
}

// CommitteeMLDSA reads the committed keys and the latest routing addresses.
// Reuse the parsed roster while the key block and stored committee are stable.
func (s *Service) CommitteeMLDSA() []network.PQAuthMember {
	block := s.kbc.CurrentBlock()
	if block == nil {
		return nil
	}
	hash := block.Hash()
	committee := bftview.LoadMember(block.NumberU64(), hash, false)
	if committee == nil {
		return nil
	}
	if cached := s.rnetRoster.Load(); cached != nil && cached.hash == hash && cached.committee == committee {
		return cached.members
	}
	members := make([]network.PQAuthMember, 0, len(committee.List))
	for _, member := range committee.List {
		if member == nil {
			return nil
		}
		blsKey, pqKey, err := bftview.ParseMemberKey(member.Public)
		if err != nil {
			return nil
		}
		members = append(members, network.PQAuthMember{
			PQMember: network.PQMember{Address: member.Address, PublicKey: blsKey}, MLDSAKey: pqKey,
		})
	}
	if committee.RlpHash() != block.CommitteeHash() {
		return nil
	}
	s.rnetRoster.Store(&rnetRoster{hash: hash, committee: committee, members: members})
	return members
}

func (s *Service) RnetAuthDomain() [32]byte {
	genesis := s.bc.Genesis().Hash()
	var chainID []byte
	if id := s.bc.Config().ChainID; id != nil {
		chainID = id.Bytes()
	}
	return crypto.Keccak256Hash(genesis[:], chainID)
}

func (s *Service) VerifyBLSDigest(public, digest, signature []byte) bool {
	if len(public) != 64 || len(digest) != 32 || len(signature) != 32 {
		return false
	}
	var key, zeroKey bls.PublicKey
	var sig, zeroSig bls.Sign
	return key.Deserialize(public) == nil && !key.IsEqual(&zeroKey) &&
		sig.Deserialize(signature) == nil && !sig.IsEqual(&zeroSig) &&
		sig.VerifyHash(&key, digest)
}

// ReplicaID binds a BLS committee identity to the RNet destination used by
// HotStuff. The finalized recovery cache snapshots this mapping before a
// KeyBlock can replace or reorder the committee.
func (s *Service) ReplicaID(publicKey *bls.PublicKey) string {
	if publicKey == nil {
		return ""
	}
	committee := bftview.GetCurrentMember()
	if committee == nil {
		return ""
	}
	for _, member := range committee.List {
		memberKey := bftview.StrToBlsPubKey(member.Public)
		if memberKey != nil && memberKey.IsEqual(publicKey) {
			return bftview.GetNodeID(member.Address, member.Public)
		}
	}
	return ""
}

// Self call by hotstuff
func (s *Service) Self() string {
	return s.netService.serverID
}

// CheckView call by hotstuff
func (s *Service) CheckView(data []byte) error {
	view := bftview.DecodeToView(data)
	if view == nil {
		return fmt.Errorf("invalid hotstuff view")
	}
	if !s.isRunning() {
		return types.ErrNotRunning
	}
	keyBlock, txBlock := s.kbc.CurrentBlock(), s.bc.CurrentBlock()
	knumber, txnumber := keyBlock.NumberU64(), txBlock.NumberU64()
	log.Debug("CheckView..", "txNumber", view.TxNumber, "keyNumber", view.KeyNumber, "local key number", knumber, "tx number", txnumber)
	err := checkViewNumbers(view.KeyNumber, view.TxNumber, knumber, txnumber)
	if err == hotstuff.ErrFutureState && s.requestSync != nil {
		// Do not accept a future view: ask the canonical Ethereum syncer to
		// fetch its missing parent and leave the message queued in HotStuff.
		s.requestSync()
	}
	if err == nil && s.IsPQConsensus(txnumber+1) &&
		(view.TxHash != txBlock.Hash() || view.KeyHash != keyBlock.Hash() || view.CommitteeHash != keyBlock.CommitteeHash()) {
		return hotstuff.ErrInvalidProposal
	}
	return err
}

func checkViewNumbers(viewKey, viewTx, localKey, localTx uint64) error {
	if viewKey < localKey {
		return hotstuff.ErrOldState
	}
	if viewKey > localKey {
		return hotstuff.ErrFutureState
	}
	if viewTx < localTx {
		return hotstuff.ErrOldState
	}
	if viewTx > localTx {
		return hotstuff.ErrFutureState
	}
	return nil
}

// OnPropose call by hotstuff
func (s *Service) OnPropose(state []byte, extra []byte, prepareViewState []byte) error { //verify new block
	log.Debug("OnPropose..")
	if !s.isRunning() {
		return types.ErrNotRunning
	}

	var block *types.Block
	if state != nil {
		block = types.DecodeToBlock(state)
	}
	if block != nil {
		if s.IsPQConsensus(block.NumberU64()) || s.IsPQConsensus(s.bc.CurrentBlockN()+1) {
			view := bftview.DecodeToView(prepareViewState)
			if view == nil || block.NumberU64() == 0 || block.NumberU64()-1 != view.TxNumber ||
				block.ParentHash() != view.TxHash || block.KeyHash() != view.KeyHash ||
				!bytes.Equal(state, block.CopyOrg().EncodeToBytes()) {
				return hotstuff.ErrInvalidProposal
			}
		}
		log.Info("OnPropose", "txNumber", block.NumberU64())
		err := s.txService.verifyTxBlock(block)
		if err != nil {
			if isRecoverableBlockValidationError(err) && s.requestSync != nil {
				s.requestSync()
			}
			log.Error("verify txblock", "number", block.NumberU64(), "err", err)
			return err
		}
		if block.BlockType() == types.Key_Block {
			kblock := types.DecodeToKeyBlock(block.KeyInfo())
			if kblock == nil {
				return fmt.Errorf("Block's extra (keyblock) is error format!")
			}
			if err := s.bc.ValidateEmbeddedKeyBlock(block, kblock); err != nil {
				return err
			}
			prepareView := bftview.DecodeToView(prepareViewState)
			if prepareView == nil {
				return fmt.Errorf("invalid authenticated Prepare view")
			}
			err := s.keyService.verifyKeyBlock(kblock, types.DecodeToCandidate(extra), prepareView)
			if err != nil {
				log.Error("verify keyblock", "number", kblock.NumberU64(), "err", err)
				return err
			}
		}
	} else {
		err := fmt.Errorf("DecodeToBlock(state) error")
		log.Error("Propose", "error", err)
		return err
	}
	if s.consensusReady() {
		s.pacetMakerTimer.start()
	}
	return nil
}

// Propose call by hotstuff
func (s *Service) Propose() (e error, kState []byte, tState []byte, extra []byte) { //buf recv by onpropose, onviewdown
	log.Debug("Propose..", "number", s.currentView.TxNumber)

	proposeOK := false
	defer func() {
		if !proposeOK {
			go func() {
				time.Sleep(2 * time.Second)
				curView := s.GetCurrentView()
				if bftview.IamLeader(curView.LeaderIndex) {
					s.hotstuffMsgQ.PushBack(&hotstuffMsg{sid: nil, lastN: s.bc.CurrentBlockN(), hMsg: &hotstuff.HotstuffMessage{Code: hotstuff.MsgTryPropose}})
				}
			}()
		} else {
			s.lastProposeTime = time.Now()
		}
	}()

	if !s.isRunning() {
		err := fmt.Errorf("not running for propose")
		return err, nil, nil, nil
	}

	s.muCurrentView.Lock()
	leaderIndex := s.currentView.LeaderIndex
	if !s.replicaView.EqualAll(&s.currentView) {
		log.Error("Propose", "replica view not equal to local current view txNumber", s.currentView.TxNumber, "keyNumber", s.currentView.KeyNumber, "LeaderIndex", leaderIndex, "NoDone",
			s.currentView.NoDone, "replica txNumber", s.replicaView.TxNumber, "keyNumber", s.replicaView.KeyNumber, "LeaderIndex", s.replicaView.LeaderIndex, "NoDone", s.replicaView.NoDone)
		s.muCurrentView.Unlock()
		return fmt.Errorf("replica view not equal to local current view"), nil, nil, nil
	}
	if !bftview.IamLeader(leaderIndex) {
		//proposeOK = true
		err := fmt.Errorf("not leader for propose")
		log.Error("Propose", "leaderIndex", leaderIndex, "error", err)
		s.muCurrentView.Unlock()
		return err, nil, nil, nil
	}
	s.muCurrentView.Unlock()

	if keyBlock, err := s.keyService.tryProposalPQRegistration(leaderIndex); err != nil {
		log.Warn("Could not propose staged PQ registrations", "err", err)
	} else if keyBlock != nil {
		data, err := s.txService.tryProposalNewKeyBlock(keyBlock)
		if err != nil {
			return err, nil, nil, nil
		}
		proposeOK = true
		return nil, nil, data, nil
	}
	if leaderIndex > 0 {
		keyblock, mb, bestCandi, err := s.keyService.tryProposalChangeCommittee(leaderIndex, !s.currentView.NoDone)
		if err == nil && keyblock != nil && mb != nil {
			if bestCandi != nil {
				extra = bestCandi.EncodeToBytes()
			}
			data, err := s.txService.tryProposalNewKeyBlock(keyblock)
			if err != nil {
				log.Warn("tryProposalNewBlock", "error", err)
				return err, nil, nil, nil
			}
			proposeOK = true
			return nil, nil, data, extra
		} else {
			log.Error("tryProposalChangeCommittee failed", "error", err)
			return fmt.Errorf("tryProposalChangeCommittee failed"), nil, nil, nil
		}
	}
	data, err := s.txService.tryProposalNewBlock(types.Normal_Block)
	if err != nil {
		log.Warn("tryProposalNewBlock", "error", err)
		return err, nil, nil, nil
	}
	proposeOK = true
	return nil, nil, data, nil
}

// OnViewDone call by hotstuff
func (s *Service) OnViewDone(tSign *hotstuff.SignedState) error {
	if tSign == nil {
		log.Warn("OnViewDone nil!")
		return nil
	}
	block := types.DecodeToBlock(tSign.State)
	err := s.txService.decideNewBlock(block, tSign.Sign, tSign.Mask, tSign.PqQC, tSign.Round)
	if err != nil {
		return err
	}

	return nil
}

// Write call by hotstuff------------------------------------------------------------------------------------------------
func (s *Service) Write(id string, data *hotstuff.HotstuffMessage) error {
	log.Info("Write", "to id", id, "code", hotstuff.ReadableMsgType(data.Code), "ViewId", data.ViewId)

	if id == s.Self() {
		s.hotstuffMsgQ.PushBack(&hotstuffMsg{sid: nil, hMsg: data})
		return nil
	}

	mb := bftview.GetCurrentMember()
	if mb == nil {
		return fmt.Errorf("can't find current committee,id %s", id)
	}
	node, _ := mb.Get(id, bftview.ID)
	if node == nil || len(node.Address) < 7 { //1.1.1.1
		err := fmt.Errorf("can't find id %s in current committee", id)
		log.Error("Couldn't send", "err", err)
		return err
	}

	return s.netService.SendRawData(node.Address, &networkMsg{Hmsg: data})
}

// Broadcast call by hotstuff
func (s *Service) Broadcast(data *hotstuff.HotstuffMessage) []error {
	log.Debug("Broadcast", "code", hotstuff.ReadableMsgType(data.Code), "ViewId", data.ViewId)
	s.hotstuffMsgQ.PushBack(&hotstuffMsg{sid: nil, hMsg: data})
	/*
		mb := bftview.GetCurrentMember()
		if mb == nil {
			return []error{fmt.Errorf("can't find current committee")}
		}
		for _, node := range mb.List {
			if IsSelf(node.Address) {
				continue
			}
			s.netService.SendRawData(node.Address, &networkMsg{Hmsg: data})
		}
	*/
	return s.netService.broadcast("", &networkMsg{Hmsg: data})
}

func (s *Service) networkMsgAck(si *network.ServerIdentity, msg *networkMsg) {
	if msg == nil {
		return
	}
	if msg.Hmsg != nil {
		// Local timer/start controls must never be accepted from RNET.
		if msg.Hmsg.Code > hotstuff.MsgDecide {
			return
		}
		s.hotstuffMsgQ.PushBack(&hotstuffMsg{sid: si, hMsg: msg.Hmsg})
		return
	}
	s.feed1.Send(committeeMsg{sid: si, cinfo: msg.Cmsg, best: msg.Bmsg})
}

func (s *Service) handleHotStuffMsg() {
	lastFinalityTimer := time.Now()
	for {
		if atomic.LoadInt32(&s.startingState) == 1 {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		s.retryPendingMessages()
		if s.consensusReady() && s.IsPQConsensus(s.bc.CurrentBlockN()+1) && time.Since(lastFinalityTimer) >= 100*time.Millisecond {
			s.handleProtocolMessage(&hotstuff.HotstuffMessage{Code: hotstuff.MsgTimer})
			lastFinalityTimer = time.Now()
		}
		data := s.hotstuffMsgQ.PopFront()
		if data == nil {
			time.Sleep(100 * time.Millisecond)
			if s.consensusReady() {
				s.handleProtocolMessage(&hotstuff.HotstuffMessage{Code: hotstuff.MsgTimer, Number: s.bc.CurrentBlockN()})
			}
			continue
		}
		msg := data.(*hotstuffMsg)
		if atomic.LoadInt32(&s.startingState) == 1 {
			// start replays the protocol manager's retained messages under its
			// own lock. Keep newly arrived messages queued until that replay has
			// completed or startup has rolled back.
			s.hotstuffMsgQ.PushBack(msg)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		msgCode := msg.hMsg.Code
		if atomic.LoadInt32(&s.runningState) != 1 && (msgCode == hotstuff.MsgStartNewView || msgCode == hotstuff.MsgTryPropose) {
			continue
		}
		log.Debug("handleHotStuffMsg", "id", msg.hMsg.Id, "code", hotstuff.ReadableMsgType(msgCode), "ViewId", msg.hMsg.ViewId)

		var curN uint64
		if msgCode == hotstuff.MsgTryPropose || msgCode == hotstuff.MsgStartNewView {
			curN = s.bc.CurrentBlockN()
			if msg.lastN < curN {
				log.Debug("handleHotStuffMsg", "code", hotstuff.ReadableMsgType(msgCode), "lastN", msg.lastN, "curN", curN)
				continue
			}
		} else if msgCode == hotstuff.MsgPrepare && msg.sid != nil {
			curBlock := s.kbc.CurrentBlock()
			keyNumber := curBlock.NumberU64()
			keyHash := curBlock.Hash()
			msgAddress := msg.sid.Address.String()
			if bftview.LoadMember(keyNumber, keyHash, true) == nil && msgAddress != s.netService.serverAddress {
				log.Debug("request committee", "keynumber", keyNumber, "send to address", msgAddress)
				s.netService.SendRawData(msgAddress, &networkMsg{Cmsg: &committeeInfo{Committee: nil, KeyHash: keyHash, KeyNumber: keyNumber}})
			}
		}

		err := s.handleProtocolMessage(msg.hMsg)
		if err != nil && msgCode == hotstuff.MsgStartNewView {
			go func(curN uint64) {
				time.Sleep(2 * time.Second)
				s.sendNewViewMsg(curN)
			}(curN)
		}
	}
}

func (s *Service) handleProtocolMessage(msg *hotstuff.HotstuffMessage) error {
	s.muProtocol.Lock()
	defer s.muProtocol.Unlock()
	return s.protocolMng.HandleMessage(msg)
}

func pendingTarget(head uint64) uint64 {
	if head == ^uint64(0) {
		return head
	}
	return head + 1
}

func (s *Service) schedulePendingRetry(targetN uint64) {
	for {
		pending := atomic.LoadUint64(&s.pendingRetryN)
		if targetN <= pending || atomic.CompareAndSwapUint64(&s.pendingRetryN, pending, targetN) {
			return
		}
	}
}

// retryPendingMessages runs on the HotStuff message goroutine so canonical
// imports cannot race the protocol manager's view maps.
func (s *Service) retryPendingMessages() {
	if atomic.LoadInt32(&s.runningState) != 1 {
		return
	}
	targetN := atomic.SwapUint64(&s.pendingRetryN, 0)
	if targetN == 0 {
		return
	}
	if current := pendingTarget(s.bc.CurrentBlockN()); current > targetN {
		targetN = current
	}
	if err := s.retryProtocolPending(targetN); err != nil {
		log.Debug("retry pending HotStuff messages", "target", targetN, "error", err)
	}
}

func (s *Service) retryProtocolPending(targetN uint64) error {
	s.muProtocol.Lock()
	defer s.muProtocol.Unlock()
	return s.protocolMng.RetryPending(targetN)
}

// -------------------------------------------------------------------------------------------------------------------------
func (s *Service) syncCommittee(mb *bftview.Committee, keyblock *types.KeyBlock) {
	if !keyblock.HasNewNode() {
		return
	}

	in := mb.In()
	s.netService.SendRawData(in.Address, &networkMsg{Cmsg: &committeeInfo{Committee: mb, KeyHash: keyblock.Hash(), KeyNumber: keyblock.NumberU64()}})

	msg := &bestCandidateInfo{Node: in, KeyHash: keyblock.Hash(), KeyNumber: keyblock.NumberU64()}
	//s.netService.broadcast("", &networkMsg{Bmsg: msg})
	for i, r := range mb.List {
		if i == 0 || IsSelf(r.Address) {
			continue
		}
		log.Debug("syncBestCandidate", "send to", r.Address)
		s.netService.SendRawData(r.Address, &networkMsg{Bmsg: msg})
	}
}

func (s *Service) storeCommitteeInCache(cmInfo *committeeInfo, best *bestCandidateInfo) {
	s.muCommitteeInfo.Lock()
	defer s.muCommitteeInfo.Unlock()
	var (
		keyHash   common.Hash
		keyNumber uint64
		committee *bftview.Committee
		node      *common.Cnode
	)
	if cmInfo != nil {
		keyHash = cmInfo.KeyHash
		keyNumber = cmInfo.KeyNumber
		committee = cmInfo.Committee
	} else if best != nil {
		keyHash = best.KeyHash
		keyNumber = best.KeyNumber
		node = best.Node
	}

	ac, ok := s.lastCmInfoMap[keyHash]
	if ok {
		if cmInfo != nil {
			ac.committee = cmInfo.Committee
		}
		if best != nil {
			ac.node = best.Node
		}
		return
	}
	//clear prev map
	maxNumber := s.kbc.CurrentBlockN()
	for hash, ac := range s.lastCmInfoMap {
		if ac.keyNumber < maxNumber-9 {
			delete(s.lastCmInfoMap, hash)
		}
	}
	log.Info("@@storeCommitteeInCache", "key number", keyNumber)

	s.lastCmInfoMap[keyHash] = &cachedCommitteeInfo{keyHash: keyHash, keyNumber: keyNumber, committee: committee, node: node}
}

// handle committee sync message
func (s *Service) handleCommitteeMsg() {
	for {
		select {
		case msg := <-s.msgCh1:
			if msg.best != nil {
				if bftview.LoadMember(msg.best.KeyNumber, msg.best.KeyHash, true) != nil {
					continue
				}
				log.Info("bestCandidate", "best KeyNumber", msg.best.KeyNumber)
				s.storeCommitteeInCache(nil, msg.best)
				continue
			}
			cInfo := msg.cinfo
			if cInfo == nil {
				continue
			}
			if cInfo.Committee == nil {
				mb := bftview.LoadMember(cInfo.KeyNumber, cInfo.KeyHash, true)
				if mb == nil {
					continue
				}
				msgAddress := msg.sid.Address.String()
				log.Debug("committeeInfo answer", "number", cInfo.KeyNumber, "adddress", msgAddress)
				r, _ := mb.Get(msgAddress, bftview.Address)
				if r != nil {
					log.Debug("committeeInfo answer..ok", "number", cInfo.KeyNumber)
					s.netService.SendRawData(msgAddress, &networkMsg{Cmsg: &committeeInfo{Committee: mb, KeyHash: cInfo.KeyHash, KeyNumber: cInfo.KeyNumber}})
				}
				continue
			}

			if bftview.LoadMember(cInfo.KeyNumber, cInfo.KeyHash, true) != nil {
				continue
			}
			log.Debug("committeeInfo", "number", cInfo.KeyNumber, "adddress", msg.sid.Address)
			keyblock := s.kbc.GetBlock(cInfo.KeyHash, cInfo.KeyNumber)
			if keyblock != nil {
				cInfo.Committee.Store(keyblock)
			} else {
				s.storeCommitteeInCache(cInfo, nil)
			}

		case <-s.msgSub1.Err():
			log.Error("handleHotStuffMsg Feed error")
			return
		}
	}
}

// Save committee by keyblock
func (s *Service) saveCommittee(curKeyBlock *types.KeyBlock) {
	mb := bftview.LoadMember(curKeyBlock.NumberU64(), curKeyBlock.Hash(), false)
	if mb != nil {
		return
	}

	var newNode *common.Cnode
	if curKeyBlock.BlockType() == types.PowReconfig || curKeyBlock.BlockType() == types.PacePowReconfig {
		newNode = &common.Cnode{
			CoinBase: curKeyBlock.InAddress(),
			Public:   curKeyBlock.InPubKey(),
		}
	}

	mb, _ = bftview.GetCommittee(newNode, curKeyBlock, false)
	if mb != nil {
		mb.StoreWithoutCallback(curKeyBlock)
	}
}

// Update committee by keyblock
func (s *Service) updateCommittee(keyBlock *types.KeyBlock) bool {
	bStore := false
	curKeyBlock := keyBlock
	if bftview.IamMember() < 0 {
		return false
	}
	if curKeyBlock == nil {
		curKeyBlock = s.kbc.CurrentBlock()
	}
	mb := bftview.LoadMember(curKeyBlock.NumberU64(), curKeyBlock.Hash(), true)
	if mb != nil {
		return bStore
	}

	s.muCommitteeInfo.Lock()
	ac, ok := s.lastCmInfoMap[curKeyBlock.Hash()]
	if ok {
		if ac.committee != nil {
			mb = ac.committee
		} else if ac.node != nil {
			mb, _ = bftview.GetCommittee(ac.node, curKeyBlock, true)
		}
	}
	s.muCommitteeInfo.Unlock()

	if mb == nil && !curKeyBlock.HasNewNode() {
		mb, _ = bftview.GetCommittee(nil, curKeyBlock, true)
	}

	if mb != nil {
		bStore = mb.Store(curKeyBlock)
	} else {
		log.Info("updateCommittee can't found committee", "txNumber", s.bc.CurrentBlockN(), "keyNumber", curKeyBlock.NumberU64())
	}
	return bStore
}

func (s *Service) Committee_OnStored(keyblock *types.KeyBlock, mb *bftview.Committee) {
	log.Debug("store committee", "keyNumber", keyblock.NumberU64(), "ip0", mb.List[0].Address, "ipn", mb.List[len(mb.List)-1].Address)
	if keyblock.HasNewNode() && keyblock.NumberU64() == s.kbc.CurrentBlockN() {
		s.netService.AdjustConnect(keyblock.OutAddress(1))
	}
}

// Request committee for keyblock
func (s *Service) Committee_Request(kNumber uint64, hash common.Hash) {
	if kNumber <= s.lastReqCmNumber || !bftview.IamMemberByNumber(kNumber, hash) {
		return
	}

	log.Debug("Committee_Request", "keynumber", kNumber)

	var parentMb *bftview.Committee
	for i := 1; i < 10; i++ {
		keyblock := s.kbc.GetBlockByNumber(kNumber - uint64(i))
		if keyblock == nil {
			return
		}
		mb := bftview.LoadMember(keyblock.NumberU64(), keyblock.Hash(), true)
		if mb != nil {
			parentMb = mb
			break
		}
	}
	if parentMb == nil {
		return
	}

	for _, node := range parentMb.List {
		if IsSelf(node.Address) {
			continue
		}
		s.netService.SendRawData(node.Address, &networkMsg{Cmsg: &committeeInfo{Committee: nil, KeyHash: hash, KeyNumber: kNumber}})
	}
	s.lastReqCmNumber = kNumber
}

// Update current view data
func (s *Service) updateCurrentView(curBlock *types.Block, curKeyBlock *types.KeyBlock, fromKeyBlock bool) { //call by keyblock done
	s.muCurrentView.Lock()
	defer s.muCurrentView.Unlock()

	if curBlock == nil {
		curBlock = s.bc.CurrentBlock()
	}
	if curKeyBlock == nil {
		curKeyBlock = s.kbc.CurrentBlock()
	}

	s.currentView.TxNumber = curBlock.NumberU64()
	s.currentView.TxHash = curBlock.Hash()
	s.currentView.KeyNumber = curKeyBlock.NumberU64()
	s.currentView.KeyHash = curKeyBlock.Hash()
	s.currentView.CommitteeHash = curKeyBlock.CommitteeHash()

	if fromKeyBlock || curBlock.NumberU64() > curKeyBlock.T_Number() {
		s.currentView.LeaderIndex = 0
		s.currentView.NoDone = true
	}
	log.Debug("updateCurrentView", "TxNumber", s.currentView.TxNumber, "KeyNumber", s.currentView.KeyNumber, "LeaderIndex", s.currentView.LeaderIndex, "NoDone", s.currentView.NoDone)
	if fromKeyBlock || (s.currentView.TxNumber >= s.waittingView.TxNumber && s.currentView.KeyNumber >= s.waittingView.KeyNumber) || curBlock.BlockType() == types.Key_Block {
		// Canonical imports continue while mining is stopped, but they must not
		// restart the pacemaker or enter a new view until start has completed.
		if s.consensusReady() {
			s.sendNewViewMsg(s.currentView.TxNumber)
		}
		s.waittingView.KeyNumber = s.currentView.KeyNumber
		s.waittingView.TxNumber = s.currentView.TxNumber
	}
}

func (s *Service) GetCurrentView() *bftview.View {
	s.muCurrentView.Lock()
	defer s.muCurrentView.Unlock()
	v := &s.currentView
	return v
}

func (s *Service) getBestCandidate(refresh bool) *types.Candidate {
	return s.keyService.getBestCandidate(refresh)
}

// Send new view when new block done
func (s *Service) sendNewViewMsg(curN uint64) {
	if s.consensusReady() {
		s.enqueueNewViewMsg(curN)
	}
}

func (s *Service) enqueueNewViewMsg(curN uint64) {
	if bftview.IamMember() >= 0 && curN >= s.bc.CurrentBlockN() {
		s.hotstuffMsgQ.PushBack(&hotstuffMsg{sid: nil, lastN: curN, hMsg: &hotstuff.HotstuffMessage{Code: hotstuff.MsgStartNewView, Number: curN}})
	}
}

var timeoutViewChanges = metrics.NewRegisteredCounter("consensus/hotstuff/view_changes/timeout", nil)

// Set next leader by prescribed rules
func (s *Service) setNextLeader(isDone bool) {
	if s.IsPQConsensus(s.bc.CurrentBlockN() + 1) {
		// The P1+ engine owns monotonic rounds and its timeout backoff.
		return
	}
	s.muCurrentView.Lock()
	defer s.muCurrentView.Unlock()

	if isDone {
		s.currentView.LeaderIndex = s.keyService.getNextLeaderIndex(0)
	} else {
		s.currentView.LeaderIndex = s.keyService.getNextLeaderIndex(s.currentView.LeaderIndex)
		timeoutViewChanges.Inc(1)
	}
	s.currentView.NoDone = !isDone
	log.Info("setNextLeader", "isDone", isDone, "index", s.currentView.LeaderIndex)

	s.waittingView.TxNumber = s.currentView.TxNumber + 1
	s.waittingView.KeyNumber = s.currentView.KeyNumber + 1
}

func (s *Service) procBlockDone(block *types.Block) {
	var keyblock *types.KeyBlock
	beKeyBlock := false
	if block.BlockType() == types.Key_Block {
		keyblock = types.DecodeToKeyBlock(block.KeyInfo())
	}

	if keyblock != nil {
		beKeyBlock = true
		log.Info("@KeyBlockDone", "number", keyblock.NumberU64(), "T_number", keyblock.T_Number())
		s.updateCommittee(keyblock)
		s.saveCommittee(keyblock)
		s.updateCurrentView(block, keyblock, true)
		s.keyService.clearCandidate(keyblock)
	} else {
		log.Info("@TxBlockDone", "number", block.NumberU64(), "keyhash", block.KeyHash())
		s.updateCommittee(nil)
		s.updateCurrentView(block, keyblock, false)
		keyblock = s.kbc.CurrentBlock()
		//s.txPool.RemoveBatch(block.Transactions())
	}

	s.netService.procBlockDone(block.NumberU64(), keyblock.NumberU64())
	if keyblock != nil {
		s.kbc.PostBlock(keyblock)
	}
	s.schedulePendingRetry(pendingTarget(block.NumberU64()))
	if s.consensusReady() {
		s.pacetMakerTimer.procBlockDone(block, keyblock, beKeyBlock)
	}
}

type consensusStartHooks struct {
	startTransport func()
	stopTransport  func()
	setRunning     func(bool)
	replayPending  func() error
	startConsensus func()
}

func runConsensusStart(hooks consensusStartHooks) error {
	hooks.startTransport()
	hooks.setRunning(true)
	if err := hooks.replayPending(); err != nil {
		hooks.setRunning(false)
		hooks.stopTransport()
		return err
	}
	hooks.startConsensus()
	return nil
}

// replayPendingSynchronouslyLocked requires muProtocol to be held.
func (s *Service) replayPendingSynchronouslyLocked() error {
	targetN := pendingTarget(s.bc.CurrentBlockN())
	for {
		if scheduled := atomic.SwapUint64(&s.pendingRetryN, 0); scheduled > targetN {
			targetN = scheduled
		}
		if current := pendingTarget(s.bc.CurrentBlockN()); current > targetN {
			targetN = current
		}
		if err := s.protocolMng.RetryPending(targetN); err != nil {
			s.schedulePendingRetry(targetN)
			return fmt.Errorf("retry pending HotStuff messages at target %d: %w", targetN, err)
		}
		if atomic.LoadUint64(&s.pendingRetryN) == 0 {
			return nil
		}
	}
}

// call by miner.start
func (s *Service) start(config *common.NodeConfig, pqKey *mldsa.PrivateKey) error {
	s.muLifecycle.Lock()
	defer s.muLifecycle.Unlock()

	if s.isRunning() {
		return nil
	}
	atomic.StoreInt32(&s.startingState, 1)
	// Wait for a message that was already in HandleMessage when startup began.
	// The queue loop observes startingState and cannot enter again while this
	// lock is held, making the retained-message replay a true startup barrier.
	s.muProtocol.Lock()
	defer func() {
		atomic.StoreInt32(&s.startingState, 0)
		s.muProtocol.Unlock()
	}()

	var key, zero bls.SecretKey
	if err := key.DeserializeHexStr(config.Private); err != nil {
		return fmt.Errorf("invalid validator BLS key: %w", err)
	}
	if key.IsEqual(&zero) {
		return errors.New("invalid zero validator BLS key")
	}
	public := key.GetPublicKey().Serialize()
	if s.netService.server.Router.PQAuthEnabled() {
		if err := s.checkRnetAuthKey(public, pqKey); err != nil {
			return err
		}
	}
	s.protocolMng.UpdateKeyPair(&key)
	s.protocolMng.SetPQSigningKey(pqKey)
	credentials := &rnetCredentials{bls: &key, public: public, pq: pqKey}
	if pqKey != nil {
		credentials.pqPublic = pqKey.PublicKey().Bytes()
	}
	s.rnetKey.Store(credentials)
	bftview.SetServerInfo(s.netService.serverAddress, config.Public)
	if config.Coinbase != "" {
		bftview.SetServerCoinBase(common.HexToAddress(config.Coinbase))
	}
	if bftview.IamMember() >= 0 {
		s.updateCommittee(nil)
	}
	// Refresh the canonical view while stopped. The transport and application
	// must then be running for retained messages to replay successfully.
	s.updateCurrentView(nil, nil, false)

	err := runConsensusStart(consensusStartHooks{
		startTransport: func() {
			s.netService.StartStop(true)
		},
		stopTransport: func() {
			s.pacetMakerTimer.stop()
			s.netService.StartStop(false)
		},
		setRunning: func(running bool) {
			if running {
				s.setRunState(1)
			} else {
				s.setRunState(0)
			}
		},
		replayPending: s.replayPendingSynchronouslyLocked,
		startConsensus: func() {
			head := s.bc.CurrentBlockN()
			s.enqueueNewViewMsg(head)
			if bftview.IamMember() >= 0 {
				s.pacetMakerTimer.start()
			}
		},
	})
	if err != nil {
		s.rnetKey.Store(nil)
		s.protocolMng.SetPQSigningKey(nil)
		return fmt.Errorf("cannot start reconfig service: %w", err)
	}
	return nil
}

func (s *Service) checkRnetAuthKey(public []byte, key *mldsa.PrivateKey) error {
	members := s.CommitteeMLDSA()
	if len(members) == 0 {
		return errors.New("rnet PQ authentication requires the current committed committee")
	}
	for _, member := range members {
		if bytes.Equal(public, member.PublicKey) {
			if key == nil || key.PublicKey().Parameters() != mldsa.MLDSA44() || !bytes.Equal(key.PublicKey().Bytes(), member.MLDSAKey) {
				return errors.New("rnet PQ authentication requires the validator's registered ML-DSA-44 key")
			}
			break
		}
	}
	return nil
}

func (s *Service) stop() {
	s.muLifecycle.Lock()
	defer s.muLifecycle.Unlock()

	if s.isRunning() {
		s.rnetKey.Store(nil)
		s.setRunState(0)
		s.protocolMng.SetPQSigningKey(nil)
		s.pacetMakerTimer.stop()
		s.netService.StartStop(false)
	}
}

func (s *Service) isRunning() bool {
	log.Info("service isRunning check")
	return atomic.LoadInt32(&s.runningState) == 1
}

func (s *Service) consensusReady() bool {
	return atomic.LoadInt32(&s.runningState) == 1 && atomic.LoadInt32(&s.startingState) == 0
}

func (s *Service) printAllStatus() {
	s.netService.GetNetBlocks(nil)
	s.netService.muIdMap.Lock()
	acks := make(map[string]*ackInfo, len(s.netService.ackMap))
	for addr, info := range s.netService.ackMap {
		acks[addr] = info
	}
	s.netService.muIdMap.Unlock()
	for addr, a := range acks {
		si := network.NewServerIdentity(addr)
		log.Info("ackInfo", "addr", addr, "id", si.ID)
		if a != nil {
			var sending int32
			if a.isSending != nil {
				sending = atomic.LoadInt32(a.isSending)
			}
			log.Info("ackInfo", "ackTm", a.ackTime(), "sendTm", a.sendTime(), "isSending", sending)
		}
	}
}

func (s *Service) setRunState(state int32) {
	atomic.StoreInt32(&s.runningState, state)
}

func (s *Service) LeaderAckTime() time.Time {
	mb := bftview.GetCurrentMember()
	if mb != nil {
		curView := s.GetCurrentView()
		leader := mb.List[curView.LeaderIndex]
		return s.netService.GetAckTime(leader.Address)
	}
	return time.Now()
}

func (s *Service) ResetLeaderAckTime() {
	mb := bftview.GetCurrentMember()
	if mb != nil {
		curView := s.GetCurrentView()
		leader := mb.List[curView.LeaderIndex]
		s.netService.ResetAckTime(leader.Address)
	}
}

func (s *Service) Exceptions(blockNumber int64) []string {
	block := s.bc.GetBlockByNumber(uint64(blockNumber))
	if block == nil {
		return nil
	}
	cm := s.kbc.GetCommitteeByHash(block.KeyHash())
	if cm == nil {
		return nil
	}
	indexs := hotstuff.MaskToExceptionIndexs(block.SignInfo().Exceptions, len(cm))
	if indexs == nil {
		return nil
	}
	var exs []string
	for _, i := range indexs {
		exs = append(exs, cm[i].CoinBase)
	}
	return exs
}

func (s *Service) TakePartInBlocks(address common.Address, checkKeyNumber int64) []string {
	coinbase := strings.ToLower(address.String())
	coinbase = coinbase[2:] //del 0x
	if checkKeyNumber < 0 || uint64(checkKeyNumber) > s.kbc.CurrentBlockN() {
		return nil
	}

	keyNumber := uint64(checkKeyNumber)
	keyblock := s.kbc.GetBlockByNumber(keyNumber)
	if keyblock == nil {
		return nil
	}
	c := bftview.LoadMember(keyNumber, keyblock.Hash(), false)
	if c == nil {
		return nil
	}
	isMember := false
	memberI := 0
	for i, r := range c.List {
		ss := strings.ToLower(r.CoinBase)
		if strings.HasPrefix(ss, "0x") {
			ss = ss[2:]
		}
		if ss == coinbase {
			isMember = true
			memberI = i
			break
		}
	}
	if !isMember {
		return nil
	}
	var takePartInNumberList []string

	fromN := keyblock.T_Number() + 1
	toN := uint64(0)
	if keyNumber == s.kbc.CurrentBlockN() {
		toN = s.bc.CurrentBlockN()
	} else {
		nextkeyblock := s.kbc.GetBlockByNumber(keyNumber + 1)
		toN = nextkeyblock.T_Number()
	}
	if toN < fromN {
		return nil
	}
	n := len(c.List)
	for i := fromN; i <= toN; i++ {
		block := s.bc.GetBlockByNumber(i)
		if block == nil {
			return nil
		}
		indexs := hotstuff.MaskToExceptionIndexs(block.SignInfo().Exceptions, n)
		if indexs == nil {
			takePartInNumberList = append(takePartInNumberList, strconv.FormatInt(int64(i), 10))
			continue
		}
		isException := false
		for _, j := range indexs {
			if j == memberI {
				isException = true
				break
			}
		}
		if !isException {
			takePartInNumberList = append(takePartInNumberList, strconv.FormatInt(int64(i), 10))
		}
	}

	return takePartInNumberList
}

func (s *Service) SwitchOK() bool {
	fromN := int(s.kbc.CurrentBlockN() - uint64(bftview.GetServerCommitteeLen()/3+1))
	if fromN <= 0 {
		return true
	}
	keyblock := s.kbc.GetBlockByNumber(uint64(fromN))
	if s.bc.CurrentBlockN()-keyblock.T_Number() > 0 {
		return true
	}
	return false
}
