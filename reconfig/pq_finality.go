package reconfig

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"

	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
)

const finalityJournalMagic = "CPH-PQ-FINALITY-JOURNAL-v1\x00"
const maxFinalityJournalSize = 24 * 1024 * 1024

// PQFinalityView derives a round's leader only from the canonical parent and
// the committed committee. The legacy pacemaker's mutable leader index is not
// an input to P1+ voting or certificate verification.
func (s *Service) PQFinalityView(height, round uint64) ([]byte, string, error) {
	if round == 0 || height == 0 {
		return nil, "", hotstuff.ErrFinalityRound
	}
	parent, key := s.bc.CurrentBlock(), s.kbc.CurrentBlock()
	if parent.NumberU64()+1 != height {
		return nil, "", hotstuff.ErrViewIdNotMatch
	}
	committee := bftview.LoadMember(key.NumberU64(), key.Hash(), false)
	if committee == nil || len(committee.List) < 2 {
		return nil, "", hotstuff.ErrInvalidReplica
	}
	index := uint((round - 1) % uint64(len(committee.List)))
	leader := committee.List[index]
	if leader == nil {
		return nil, "", hotstuff.ErrInvalidReplica
	}
	view := &bftview.View{TxNumber: parent.NumberU64(), TxHash: parent.Hash(), KeyNumber: key.NumberU64(), KeyHash: key.Hash(), CommitteeHash: key.CommitteeHash(), LeaderIndex: index, NoDone: true}
	return view.EncodeToBytes(), bftview.GetNodeID(leader.Address, leader.Public), nil
}

func (s *Service) finalityJournalPath(identity []byte) (string, error) {
	if s.finalityPath == "" || len(identity) == 0 {
		return "", hotstuff.ErrFinalityStorage
	}
	genesis := s.bc.Genesis().Hash()
	chain := s.bc.Config().ChainID
	if chain == nil {
		return "", hotstuff.ErrFinalityStorage
	}
	key := crypto.Keccak256Hash([]byte(finalityJournalMagic), genesis[:], chain.Bytes(), identity)
	return filepath.Join(s.finalityPath, key.Hex()[2:]+".rlp"), nil
}

func readFinalityJournal(path string) ([]byte, error) {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() < int64(len(finalityJournalMagic)+sha256.Size) || info.Size() > maxFinalityJournalSize {
		return nil, hotstuff.ErrFinalityStorage
	}
	data := make([]byte, info.Size())
	if _, err := file.ReadAt(data, 0); err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(data, []byte(finalityJournalMagic)) {
		return nil, hotstuff.ErrFinalityStorage
	}
	start := len(finalityJournalMagic)
	payload := data[start+sha256.Size:]
	digest := sha256.Sum256(payload)
	if !bytes.Equal(data[start:start+sha256.Size], digest[:]) {
		return nil, hotstuff.ErrFinalityStorage
	}
	return payload, nil
}

func writeFinalityJournal(path string, state []byte) error {
	if len(state) == 0 || len(state)+len(finalityJournalMagic)+sha256.Size > maxFinalityJournalSize {
		return hotstuff.ErrFinalityStorage
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	digest := sha256.Sum256(state)
	data := append([]byte(finalityJournalMagic), digest[:]...)
	data = append(data, state...)
	file, err := os.CreateTemp(directory, ".finality-*")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	// Sync the rename and each containing directory. MkdirAll can create more
	// than one directory on the first vote; syncing only the leaf would leave
	// its own name vulnerable to a power loss after returning success.
	for {
		dir, err := os.Open(directory)
		if err != nil {
			return err
		}
		err = dir.Sync()
		closeErr := dir.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			return nil
		}
		directory = parent
	}
}

func (s *Service) LoadPQFinalityState(identity []byte) ([]byte, error) {
	path, err := s.finalityJournalPath(identity)
	if err != nil {
		return nil, err
	}
	return readFinalityJournal(path)
}

func (s *Service) SavePQFinalityState(identity, state []byte) error {
	path, err := s.finalityJournalPath(identity)
	if err != nil {
		return err
	}
	return writeFinalityJournal(path, state)
}

// RequestPQFinalitySync runs through the existing canonical chain syncer. The
// protocol rate-limits this hint and still verifies every proposal after sync.
func (s *Service) RequestPQFinalitySync() {
	if s.requestSync != nil {
		s.requestSync()
	}
}
