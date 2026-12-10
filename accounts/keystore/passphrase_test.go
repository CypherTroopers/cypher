// Copyright 2016 The go-ethereum Authors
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

package keystore

import (
	"bytes"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/ioutil"
	"os"
	"runtime"
	"testing"

	"github.com/cypherium/cypher/accounts"
	"github.com/cypherium/cypher/common"
)

const (
	veryLightScryptN = 2
	veryLightScryptP = 1
)

// Tests that a json key file can be decrypted and encrypted in multiple rounds.
func TestKeyEncryptDecrypt(t *testing.T) {
	keyjson, err := ioutil.ReadFile("testdata/very-light-scrypt.json")
	if err != nil {
		t.Fatal(err)
	}
	password := ""
	address := common.HexToAddress("45dea0fb0bba44f4fcf290bba71fd57d7117cbb8")

	// Do a few rounds of decryption and encryption
	for i := 0; i < 3; i++ {
		// Try a bad password first
		if _, err := DecryptKey(keyjson, password+"bad"); err == nil {
			t.Errorf("test %d: json key decrypted with bad password", i)
		}
		// Decrypt with the correct password
		key, err := DecryptKey(keyjson, password)
		if err != nil {
			t.Fatalf("test %d: json key failed to decrypt: %v", i, err)
		}
		if key.Address != address {
			t.Errorf("test %d: key address mismatch: have %x, want %x", i, key.Address, address)
		}
		if key.MLDSASeed != nil {
			t.Fatalf("legacy key unexpectedly has an ML-DSA seed")
		}
		// Recrypt with a new password and start over
		password += "new data appended"
		if keyjson, err = EncryptKey(key, password, veryLightScryptN, veryLightScryptP); err != nil {
			t.Errorf("test %d: failed to recrypt key %v", i, err)
		}
	}
}

func TestMLDSAKeyStoreLifecycle(t *testing.T) {
	dir := t.TempDir()
	ks := NewKeyStore(dir, veryLightScryptN, veryLightScryptP)
	account, err := ks.NewAccount25519("validator password")
	if err != nil {
		t.Fatal(err)
	}
	readKeyFile := func() []byte {
		t.Helper()
		raw, err := os.ReadFile(account.URL.Path)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	before := readKeyFile()
	legacy, err := DecryptKey(before, "validator password")
	if err != nil || legacy.MLDSASeed != nil {
		t.Fatalf("legacy validator file: %v", err)
	}
	defer legacy.clearPrivateKeys()
	blsBefore, _, err := ks.GetKeyPair(account, "validator password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ks.GetMLDSAKey(account, "validator password"); !errors.Is(err, ErrNoMLDSAKey) {
		t.Fatalf("missing key: %v", err)
	}
	if _, err := ks.GenerateMLDSAKey(account, "incorrect"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong password: %v", err)
	}
	if !bytes.Equal(before, readKeyFile()) {
		t.Fatal("wrong password changed the key file")
	}

	public, err := ks.GenerateMLDSAKey(account, "validator password")
	if err != nil {
		t.Fatal(err)
	}
	after := readKeyFile()
	key, err := DecryptKey(after, "validator password")
	if err != nil {
		t.Fatal(err)
	}
	defer key.clearPrivateKeys()
	if _, err := json.Marshal(key); !errors.Is(err, errMLDSAEncryptedStorage) {
		t.Fatalf("plaintext key encoding: %v", err)
	}
	var original, enrolled struct {
		Address string           `json:"address"`
		ID      string           `json:"id"`
		Crypto  json.RawMessage  `json:"crypto"`
		PQ      *mldsaCryptoJSON `json:"mldsacrypto"`
	}
	if err := json.Unmarshal(before, &original); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(after, &enrolled); err != nil {
		t.Fatal(err)
	}
	if original.Address != enrolled.Address || original.ID != enrolled.ID || !bytes.Equal(original.Crypto, enrolled.Crypto) {
		t.Fatal("validator identity or legacy encrypted key changed")
	}
	var legacyCrypto CryptoJSON
	if err := json.Unmarshal(enrolled.Crypto, &legacyCrypto); err != nil {
		t.Fatal(err)
	}
	if enrolled.PQ == nil || enrolled.PQ.Cipher != mldsaCipher ||
		enrolled.PQ.CipherParams.IV == legacyCrypto.CipherParams.IV ||
		enrolled.PQ.KDFParams.Salt == legacyCrypto.KDFParams["salt"] {
		t.Fatal("the PQ record must be independently encrypted")
	}
	info, err := os.Stat(account.URL.Path)
	if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		t.Fatalf("key file is not private: %v, %v", info, err)
	}

	reopened := NewKeyStore(dir, veryLightScryptN, veryLightScryptP)
	private, err := reopened.GetMLDSAKey(account, "validator password")
	if err != nil {
		t.Fatal(err)
	}
	seed := private.Bytes()
	defer clear(seed)
	if bytes.Contains(after, []byte(hex.EncodeToString(seed))) {
		t.Fatal("unencrypted ML-DSA seed in key file")
	}
	opts := &mldsa.Options{Context: "CPH-KEYSTORE-TEST"}
	message := []byte("validator signed after reopening the keystore")
	signature, err := private.SignDeterministic(message, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(public, message, signature, opts); err != nil {
		t.Fatal(err)
	}
	if again, err := reopened.GenerateMLDSAKey(account, "validator password"); err != nil ||
		!again.Equal(public) || !bytes.Equal(after, readKeyFile()) {
		t.Fatalf("second keygen changed the key or file: %v", err)
	}
	if blsAfter, _, err := reopened.GetKeyPair(account, "validator password"); err != nil || !bytes.Equal(blsBefore, blsAfter) {
		t.Fatalf("legacy BLS key after reopening: %v", err)
	}

	exported, err := reopened.Export(account, "validator password", "backup password")
	if err != nil {
		t.Fatal(err)
	}
	backup := NewKeyStore(t.TempDir(), veryLightScryptN, veryLightScryptP)
	imported, err := backup.Import(exported, "backup password", "restored password")
	if err != nil || imported.Address != account.Address {
		t.Fatalf("restore key: %v", err)
	}
	if err := reopened.Update(account, "validator password", "new password"); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.GetMLDSAKey(account, "validator password"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("old password after update: %v", err)
	}
	for _, restored := range []struct {
		ks       *KeyStore
		account  accounts.Account
		password string
	}{{reopened, account, "new password"}, {backup, imported, "restored password"}} {
		private, err := restored.ks.GetMLDSAKey(restored.account, restored.password)
		if err != nil || !private.PublicKey().Equal(public) {
			t.Fatalf("ML-DSA key after re-encryption: %v", err)
		}
	}
}

func TestMLDSAKeyStoreRejectsTampering(t *testing.T) {
	ks := NewKeyStore(t.TempDir(), veryLightScryptN, veryLightScryptP)
	a, err := ks.NewAccount25519("password")
	if err != nil {
		t.Fatal(err)
	}
	b, err := ks.NewAccount25519("password")
	if err != nil {
		t.Fatal(err)
	}
	readEnrolled := func(account accounts.Account) encryptedKeyJSONV3 {
		t.Helper()
		if _, err := ks.GenerateMLDSAKey(account, "password"); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(account.URL.Path)
		if err != nil {
			t.Fatal(err)
		}
		var record encryptedKeyJSONV3
		if err := json.Unmarshal(data, &record); err != nil {
			t.Fatal(err)
		}
		return record
	}
	original, other := readEnrolled(a), readEnrolled(b)
	for _, test := range []struct {
		name   string
		change func(*mldsaCryptoJSON)
		want   error
	}{
		{"swapped account", func(r *mldsaCryptoJSON) { *r = *other.MLDSACrypto }, ErrDecrypt},
		{"nonce changed", func(r *mldsaCryptoJSON) {
			nonce, _ := hex.DecodeString(r.CipherParams.IV)
			nonce[0] ^= 1
			r.CipherParams.IV = hex.EncodeToString(nonce)
		}, ErrDecrypt},
		{"tag changed", func(r *mldsaCryptoJSON) {
			data, _ := hex.DecodeString(r.CipherText)
			data[len(data)-1] ^= 1
			r.CipherText = hex.EncodeToString(data)
		}, ErrDecrypt},
		{"oversized work factor", func(r *mldsaCryptoJSON) { r.KDFParams.N = StandardScryptN * 2 }, errInvalidMLDSAKey},
		{"short nonce", func(r *mldsaCryptoJSON) { r.CipherParams.IV = "00" }, errInvalidMLDSAKey},
	} {
		t.Run(test.name, func(t *testing.T) {
			record, pqRecord := original, *original.MLDSACrypto
			record.MLDSACrypto = &pqRecord
			test.change(record.MLDSACrypto)
			data, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecryptKey(data, "password"); !errors.Is(err, test.want) {
				t.Fatalf("tampered keystore: got %v, want %v", err, test.want)
			}
		})
	}
}

func TestMLDSAKeyStoreEnrollmentConflicts(t *testing.T) {
	dir := t.TempDir()
	ks := NewKeyStore(dir, veryLightScryptN, veryLightScryptP)
	ecdsaAccount, err := ks.NewAccount("password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ks.GenerateMLDSAKey(ecdsaAccount, "password"); !errors.Is(err, errMLDSARequiresValidator) {
		t.Fatalf("ECDSA enrollment: %v", err)
	}
	validator, err := ks.NewAccount25519("password")
	if err != nil {
		t.Fatal(err)
	}
	other := NewKeyStore(dir, veryLightScryptN, veryLightScryptP)
	_, lock, err := ks.lockKeyFile(validator)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	if _, err := other.GenerateMLDSAKey(validator, "password"); err == nil {
		t.Fatal("keygen wrote the locked key file")
	}
	if err := other.Update(validator, "password", "new password"); err == nil {
		t.Fatal("update wrote the locked key file")
	}
	if err := other.Delete(validator, "password"); err == nil {
		t.Fatal("delete removed the locked key file")
	}
	if _, err := other.GetMLDSAKey(validator, "password"); !errors.Is(err, ErrNoMLDSAKey) {
		t.Fatalf("the locked key changed: %v", err)
	}
}
