package reconfig

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/reconfig/hotstuff"
	"github.com/cypherium/cypher/rnet/network"
)

func TestFinalityJournalDurableReplacementAndCorruption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "finality", "validator.rlp")
	if state, err := readFinalityJournal(path); err != nil || state != nil {
		t.Fatalf("new journal: %v", err)
	}
	for _, expected := range [][]byte{[]byte("first signed state"), []byte("later locked state")} {
		if err := writeFinalityJournal(path, expected); err != nil {
			t.Fatal(err)
		}
		actual, err := readFinalityJournal(path)
		if err != nil || !bytes.Equal(actual, expected) {
			t.Fatalf("journal replacement did not persist: %v", err)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("journal mode is not private: %v", err)
		}
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	encoded[len(encoded)-1] ^= 1
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readFinalityJournal(path); err == nil {
		t.Fatal("corrupted signing journal was accepted")
	}
}

func TestFinalityJournalRejectsTruncation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "validator.rlp")
	if err := os.WriteFile(path, []byte(finalityJournalMagic), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readFinalityJournal(path); err == nil {
		t.Fatal("truncated signing journal was accepted")
	}
}

func TestFinalityNetworkIngressRejectsLocalControls(t *testing.T) {
	service := &Service{hotstuffMsgQ: common.QueueNew()}
	peer := network.NewServerIdentity("127.0.0.1:9999")
	for _, code := range []uint32{hotstuff.MsgStartNewView, hotstuff.MsgTryPropose, hotstuff.MsgTimer, hotstuff.MsgNextView, ^uint32(0)} {
		service.networkMsgAck(peer, &networkMsg{Hmsg: &hotstuff.HotstuffMessage{Code: code}})
		if service.hotstuffMsgQ.Len() != 0 {
			t.Fatalf("remote local-control code %d entered the protocol queue", code)
		}
	}
	service.networkMsgAck(peer, &networkMsg{Hmsg: &hotstuff.HotstuffMessage{Code: hotstuff.MsgNewView}})
	if service.hotstuffMsgQ.Len() != 1 {
		t.Fatal("network vote was rejected with the local controls")
	}
}
