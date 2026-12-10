package types

import (
	"crypto/mldsa"
	"errors"
	"math/big"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/common/hexutil"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/rlp"
)

const (
	LegacyTxType uint8 = 0
	PQTxType     uint8 = 0x50
	PQTxMLDSA44  uint8 = 0x02

	PQTxContext = "CPH-PQTX-v1"

	// PQIntrinsicGas prices signature verification and the fixed-size key and
	// signature carried outside regular transaction calldata.
	PQIntrinsicGas = params.MLDSAVerifyBaseGas + params.TxDataNonZeroGasFrontier*(mldsa.MLDSA44PublicKeySize+mldsa.MLDSA44SignatureSize)
)

var (
	ErrTxTypeNotSupported = errors.New("transaction type not supported")
	ErrPQTxNotActive      = errors.New("native PQ transactions are not active")
	ErrInvalidPQTx        = errors.New("invalid ML-DSA transaction fields")
	ErrInvalidPQSignature = errors.New("invalid ML-DSA-44 transaction signature")
)

type pqTxData struct {
	typ     uint8
	chainID *big.Int
	public  [mldsa.MLDSA44PublicKeySize]byte
	sig     [mldsa.MLDSA44SignatureSize]byte
}

type pqTxPayload struct {
	ChainID *big.Int
	Nonce   uint64
	Price   *big.Int
	Gas     uint64
	To      *common.Address `rlp:"nil"`
	Value   *big.Int
	Input   []byte
	ParamID uint8
	Public  [mldsa.MLDSA44PublicKeySize]byte
	Sig     [mldsa.MLDSA44SignatureSize]byte
}

func validPQFields(chainID, price, value *big.Int) bool {
	return chainID != nil && chainID.Sign() > 0 && chainID.BitLen() <= 256 &&
		price != nil && price.Sign() >= 0 && price.BitLen() <= 256 &&
		value != nil && value.Sign() >= 0 && value.BitLen() <= 256
}

// SignPQTransaction signs the call or contract creation described by tx with
// an ML-DSA-44 key. It returns a separate transaction for the specified chain.
func SignPQTransaction(tx *Transaction, chainID *big.Int, key *mldsa.PrivateKey) (*Transaction, error) {
	if tx != nil && IsPQMigrationType(tx.Type()) {
		return nil, ErrTxTypeNotSupported
	}
	return signPQTransaction(PQTxType, tx, chainID, key)
}

func signPQTransaction(typ uint8, tx *Transaction, chainID *big.Int, key *mldsa.PrivateKey) (*Transaction, error) {
	if tx == nil || key == nil || !validPQFields(chainID, tx.data.Price, tx.data.Amount) ||
		!validMigrationFields(typ, tx.data.Recipient, tx.data.Amount, tx.data.Payload) {
		return nil, ErrInvalidPQTx
	}
	public := key.PublicKey()
	if public.Parameters() != mldsa.MLDSA44() {
		return nil, ErrInvalidPQTx
	}
	signed := newTransaction(tx.Nonce(), tx.To(), tx.data.Amount, tx.Gas(), tx.data.Price, tx.data.Payload)
	signed.pq = &pqTxData{typ: typ, chainID: new(big.Int).Set(chainID)}
	copy(signed.pq.public[:], public.Bytes())
	if typ == PQRevealTxType {
		if err := verifyMigrationProof(chainID, pqAddress(signed.pq.public[:]), tx.data.Payload); err != nil {
			return nil, err
		}
	}
	digest := signed.pqSigningHash()
	signature, err := key.Sign(nil, digest[:], &mldsa.Options{Context: PQTxContext})
	if err != nil {
		return nil, err
	}
	copy(signed.pq.sig[:], signature)
	return signed, nil
}

// PQAddress derives a native account address from an ML-DSA-44 public key.
func PQAddress(public []byte) (common.Address, error) {
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA44(), public); err != nil {
		return common.Address{}, err
	}
	return pqAddress(public), nil
}

func pqAddress(public []byte) common.Address {
	return common.BytesToAddress(crypto.Keccak256([]byte("CPH-PQ-ADDR-v1"), []byte{PQTxMLDSA44}, public)[12:])
}

func prefixedRLPHash(prefix byte, value interface{}) (hash common.Hash) {
	hasher := hasherPool.Get().(crypto.KeccakState)
	defer hasherPool.Put(hasher)
	hasher.Reset()
	hasher.Write([]byte{prefix})
	rlp.Encode(hasher, value)
	hasher.Read(hash[:])
	return hash
}

func encodeTypedPayload(typ uint8, value interface{}) ([]byte, error) {
	encoded, err := rlp.EncodeToBytes(value)
	if err != nil {
		return nil, err
	}
	return append([]byte{typ}, encoded...), nil
}

func (tx *Transaction) pqSigningHash() common.Hash {
	fields := []interface{}{tx.pq.chainID, tx.Nonce(), tx.data.Price, tx.Gas(), tx.data.Recipient,
		tx.data.Amount, tx.data.Payload, PQTxMLDSA44, tx.pq.public[:]}
	return prefixedRLPHash(tx.Type(), fields)
}

func (tx *Transaction) pqSender(chainID *big.Int) (common.Address, error) {
	if chainID == nil || tx.pq.chainID.Cmp(chainID) != 0 {
		return common.Address{}, ErrInvalidChainId
	}
	public, err := mldsa.NewPublicKey(mldsa.MLDSA44(), tx.pq.public[:])
	if err != nil {
		return common.Address{}, ErrInvalidPQSignature
	}
	digest := tx.pqSigningHash()
	if err := mldsa.Verify(public, digest[:], tx.pq.sig[:], &mldsa.Options{Context: PQTxContext}); err != nil {
		return common.Address{}, ErrInvalidPQSignature
	}
	address := pqAddress(tx.pq.public[:])
	if tx.Type() == PQRevealTxType {
		if err := verifyMigrationProof(chainID, address, tx.data.Payload); err != nil {
			return common.Address{}, err
		}
	}
	return address, nil
}

func (tx *Transaction) pqPayload() pqTxPayload {
	return pqTxPayload{ChainID: tx.pq.chainID, Nonce: tx.Nonce(), Price: tx.data.Price, Gas: tx.Gas(),
		To: tx.data.Recipient, Value: tx.data.Amount, Input: tx.data.Payload,
		ParamID: PQTxMLDSA44, Public: tx.pq.public, Sig: tx.pq.sig}
}

func (tx *Transaction) decodePQBinary(input []byte) error {
	if len(input) == 0 || !isPQTxType(input[0]) {
		return ErrTxTypeNotSupported
	}
	var payload pqTxPayload
	if err := rlp.DecodeBytes(input[1:], &payload); err != nil {
		return err
	}
	if payload.ParamID != PQTxMLDSA44 || !validPQFields(payload.ChainID, payload.Price, payload.Value) ||
		!validMigrationFields(input[0], payload.To, payload.Value, payload.Input) {
		return ErrInvalidPQTx
	}
	*tx = *newTransaction(payload.Nonce, payload.To, payload.Value, payload.Gas, payload.Price, payload.Input)
	tx.pq = &pqTxData{typ: input[0], chainID: payload.ChainID, public: payload.Public, sig: payload.Sig}
	return nil
}

type pqTxJSON struct {
	Type      hexutil.Uint64  `json:"type"`
	ChainID   *hexutil.Big    `json:"chainId"`
	Nonce     *hexutil.Uint64 `json:"nonce"`
	GasPrice  *hexutil.Big    `json:"gasPrice"`
	Gas       *hexutil.Uint64 `json:"gas"`
	To        *common.Address `json:"to"`
	Value     *hexutil.Big    `json:"value"`
	Input     *hexutil.Bytes  `json:"input"`
	ParamID   hexutil.Uint64  `json:"paramId"`
	PublicKey hexutil.Bytes   `json:"publicKey"`
	Signature hexutil.Bytes   `json:"signature"`
	Hash      common.Hash     `json:"hash"`
}

func (tx *Transaction) pqJSON() pqTxJSON {
	nonce, gas, input := hexutil.Uint64(tx.Nonce()), hexutil.Uint64(tx.Gas()), hexutil.Bytes(tx.data.Payload)
	return pqTxJSON{Type: hexutil.Uint64(tx.Type()), ChainID: (*hexutil.Big)(tx.pq.chainID), Nonce: &nonce,
		GasPrice: (*hexutil.Big)(tx.data.Price), Gas: &gas, To: tx.data.Recipient,
		Value: (*hexutil.Big)(tx.data.Amount), Input: &input, ParamID: hexutil.Uint64(PQTxMLDSA44),
		PublicKey: tx.pq.public[:], Signature: tx.pq.sig[:], Hash: tx.Hash()}
}

func (tx *Transaction) decodePQJSON(payload pqTxJSON) error {
	chainID, price, value := (*big.Int)(payload.ChainID), (*big.Int)(payload.GasPrice), (*big.Int)(payload.Value)
	if payload.ParamID != hexutil.Uint64(PQTxMLDSA44) || payload.Nonce == nil || payload.Gas == nil || payload.Input == nil ||
		len(payload.PublicKey) != mldsa.MLDSA44PublicKeySize || len(payload.Signature) != mldsa.MLDSA44SignatureSize ||
		!validPQFields(chainID, price, value) || !validMigrationFields(uint8(payload.Type), payload.To, value, *payload.Input) {
		return ErrInvalidPQTx
	}
	*tx = *newTransaction(uint64(*payload.Nonce), payload.To, value, uint64(*payload.Gas), price, *payload.Input)
	tx.pq = &pqTxData{typ: uint8(payload.Type), chainID: chainID}
	copy(tx.pq.public[:], payload.PublicKey)
	copy(tx.pq.sig[:], payload.Signature)
	return nil
}
