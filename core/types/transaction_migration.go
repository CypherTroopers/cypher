package types

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/mldsa"
	"errors"
	"math/big"

	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/params"
)

const (
	PQCommitTxType      uint8 = 0x51
	PQRevealTxType      uint8 = 0x52
	legacyPublicKeySize       = 65
	legacySignatureSize       = 65
	migrationProofSize        = legacyPublicKeySize + common.HashLength + legacySignatureSize
)

var (
	ErrLegacyTxFrozen        = errors.New("legacy ECDSA transactions are frozen")
	ErrMigrationCommitEnd    = errors.New("PQ migration commitment window is closed")
	ErrMigrationRevealEarly  = errors.New("PQ migration reveal is not active")
	ErrMigrationRevealEnd    = errors.New("PQ migration reveal window is closed")
	ErrInvalidMigrationProof = errors.New("invalid ECDSA migration proof")
)

// PQMigrationRegistryAddress is the account where the protocol keeps its migration records.
func PQMigrationRegistryAddress() common.Address { return common.Address{18: 0xc0, 19: 0xdf} }

func PQMigrationCommitSlot(destination common.Address, commitment common.Hash) common.Hash {
	return crypto.Keccak256Hash([]byte("CPH-MIG-COMMIT-v1"), destination[:], commitment[:])
}

func PQMigrationCompletedSlot(source common.Address) common.Hash {
	return crypto.Keccak256Hash([]byte("CPH-MIG-DONE-v1"), source[:])
}

func isPQTxType(typ uint8) bool {
	return typ == PQTxType || IsPQMigrationType(typ)
}

func IsPQMigrationType(typ uint8) bool { return typ == PQCommitTxType || typ == PQRevealTxType }

// CheckTransactionType is shared by block validation, RPC and the pool.
func CheckTransactionType(config *params.ChainConfig, number *big.Int, typ uint8) error {
	frozen := config.IsPQDefault(number)
	switch typ {
	case LegacyTxType:
		if frozen {
			return ErrLegacyTxFrozen
		}
		return nil
	case PQTxType, PQCommitTxType, PQRevealTxType:
		if !config.IsPQTx(number) {
			return ErrPQTxNotActive
		}
		if typ == PQCommitTxType && frozen {
			return ErrMigrationCommitEnd
		}
		if typ == PQRevealTxType {
			if config.IsPQRetireLegacy(number) {
				return ErrMigrationRevealEnd
			}
			if !frozen {
				return ErrMigrationRevealEarly
			}
		}
		return nil
	default:
		return ErrTxTypeNotSupported
	}
}

func pqTransactionOverhead(typ uint8) uint64 {
	switch typ {
	case PQTxType:
		return PQIntrinsicGas
	case PQCommitTxType:
		return PQIntrinsicGas + params.SstoreInitGasEIP2200
	case PQRevealTxType:
		return PQIntrinsicGas + params.EcrecoverGas + params.SstoreInitGasEIP2200 + params.SstoreCleanGasEIP2200
	}
	return 0
}

func validMigrationFields(typ uint8, to *common.Address, value *big.Int, input []byte) bool {
	if !IsPQMigrationType(typ) {
		return true
	}
	if to == nil || *to != PQMigrationRegistryAddress() || value.Sign() != 0 {
		return false
	}
	if typ == PQCommitTxType {
		return len(input) == common.HashLength && common.BytesToHash(input) != (common.Hash{})
	}
	return validMigrationProofEncoding(input)
}

func validMigrationProofEncoding(proof []byte) bool {
	return len(proof) == migrationProofSize && proof[0] == 4 && proof[migrationProofSize-1] <= 1
}

func migrationProofDigest(chainID *big.Int, destination common.Address, salt []byte) common.Hash {
	return prefixedRLPHash(PQRevealTxType, []interface{}{"CPH-MIG-REVEAL-v1", chainID, destination, salt})
}

// SignPQMigrationProof creates the secret reveal bytes. Keep the entire proof
// private until the commitment has matured and legacy transactions are frozen.
func SignPQMigrationProof(chainID *big.Int, destination common.Address, salt common.Hash, key *ecdsa.PrivateKey) ([]byte, error) {
	if chainID == nil || chainID.Sign() <= 0 || chainID.BitLen() > 256 || key == nil {
		return nil, ErrInvalidMigrationProof
	}
	digest := migrationProofDigest(chainID, destination, salt[:])
	sig, err := crypto.Sign(digest[:], key)
	if err != nil {
		return nil, err
	}
	proof := make([]byte, 0, migrationProofSize)
	proof = append(proof, crypto.FromECDSAPub(&key.PublicKey)...)
	proof = append(proof, salt[:]...)
	return append(proof, sig...), nil
}

// PQMigrationSource returns the address claimed by a structurally valid proof.
// The PQ transaction signer verifies the ECDSA signature before admitting it.
func PQMigrationSource(proof []byte) (common.Address, error) {
	if !validMigrationProofEncoding(proof) {
		return common.Address{}, ErrInvalidMigrationProof
	}
	return common.BytesToAddress(crypto.Keccak256(proof[1:legacyPublicKeySize])[12:]), nil
}

func verifyMigrationProof(chainID *big.Int, destination common.Address, proof []byte) error {
	if !validMigrationProofEncoding(proof) {
		return ErrInvalidMigrationProof
	}
	saltEnd := legacyPublicKeySize + common.HashLength
	sig := proof[saltEnd:]
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:64])
	if !crypto.ValidateSignatureValues(sig[64], r, s, true) {
		return ErrInvalidMigrationProof
	}
	digest := migrationProofDigest(chainID, destination, proof[legacyPublicKeySize:saltEnd])
	pub, err := crypto.Ecrecover(digest[:], sig)
	if err != nil || !bytes.Equal(pub, proof[:legacyPublicKeySize]) {
		return ErrInvalidMigrationProof
	}
	return nil
}

// PQMigrationCommitment binds a destination to the exact secret proof, which
// includes the old account's signature. Knowledge of the old public key alone
// does not let someone commit a competing proof in advance.
func PQMigrationCommitment(destination common.Address, proof []byte) (common.Hash, error) {
	source, err := PQMigrationSource(proof)
	if err != nil {
		return common.Hash{}, err
	}
	return crypto.Keccak256Hash([]byte("CPH-MIG-v1"), source[:], destination[:], proof), nil
}

func SignPQMigrationCommit(chainID *big.Int, nonce, gas uint64, gasPrice *big.Int, commitment common.Hash, key *mldsa.PrivateKey) (*Transaction, error) {
	tx := NewTransaction(nonce, PQMigrationRegistryAddress(), nil, gas, gasPrice, commitment[:])
	return signPQTransaction(PQCommitTxType, tx, chainID, key)
}

func SignPQMigrationReveal(chainID *big.Int, nonce, gas uint64, gasPrice *big.Int, proof []byte, key *mldsa.PrivateKey) (*Transaction, error) {
	tx := NewTransaction(nonce, PQMigrationRegistryAddress(), nil, gas, gasPrice, proof)
	return signPQTransaction(PQRevealTxType, tx, chainID, key)
}
