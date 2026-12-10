package ethapi

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"math/big"
	"testing"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/common/hexutil"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto"
)

type receiptTestBackend struct {
	Backend
	tx      *types.Transaction
	receipt *types.Receipt
}

func (b receiptTestBackend) GetTransaction(context.Context, common.Hash) (*types.Transaction, common.Hash, uint64, uint64, error) {
	return b.tx, common.Hash{1}, 450000, 0, nil
}

func (b receiptTestBackend) GetReceipts(context.Context, common.Hash) (types.Receipts, error) {
	return types.Receipts{b.receipt}, nil
}

func TestGetTransactionReceiptStatus(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	tx, err := types.SignTx(types.NewTransaction(0, common.Address{1}, big.NewInt(1), 21000, big.NewInt(1), nil),
		types.NewEIP155Signer(big.NewInt(16166)), key)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name    string
		receipt *types.Receipt
		want    uint64
	}{
		{"success", types.NewReceipt(nil, false, 21000), types.ReceiptStatusSuccessful},
		{"revert", types.NewReceipt(nil, true, 21000), types.ReceiptStatusFailed},
		{"historical state root", &types.Receipt{PostState: make([]byte, 32)}, types.ReceiptStatusSuccessful},
	} {
		t.Run(tt.name, func(t *testing.T) {
			api := &PublicTransactionPoolAPI{b: receiptTestBackend{tx: tx, receipt: tt.receipt}}
			result, err := api.GetTransactionReceipt(context.Background(), tx.Hash())
			if err != nil {
				t.Fatal(err)
			}
			if got := result["status"]; got != hexutil.Uint64(tt.want) {
				t.Fatalf("receipt status = %v, want %d", got, tt.want)
			}
		})
	}
}

func TestPQTransactionRPCJSON(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	unsigned := types.NewTransaction(0, common.Address{1}, big.NewInt(1), 298776, big.NewInt(1), nil)
	tx, err := types.SignPQTransaction(unsigned, big.NewInt(16166), key)
	if err != nil {
		t.Fatal(err)
	}
	sender, err := types.PQAddress(key.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	rpcTx := newRPCTransaction(tx, common.Hash{1}, 450000, 0)
	if rpcTx.From != sender || rpcTx.Type != 0x50 || rpcTx.V != nil || rpcTx.R != nil || rpcTx.S != nil {
		t.Fatal("PQ RPC transaction contains incorrect type, sender, or signature fields")
	}
	jsonTx, err := json.Marshal(rpcTx)
	if err != nil {
		t.Fatal(err)
	}
	var decoded types.Transaction
	if err := json.Unmarshal(jsonTx, &decoded); err != nil || decoded.Hash() != tx.Hash() {
		t.Fatalf("RPC does not round-trip the typed transaction: %v", err)
	}
	receipt := types.NewReceipt(nil, false, 298776)
	receipt.Type = types.PQTxType
	api := &PublicTransactionPoolAPI{b: receiptTestBackend{tx: tx, receipt: receipt}}
	result, err := api.GetTransactionReceipt(context.Background(), tx.Hash())
	if err != nil || result["from"] != sender || result["type"] != hexutil.Uint64(0x50) {
		t.Fatalf("typed RPC receipt contains incorrect type or sender: %v", err)
	}
}
