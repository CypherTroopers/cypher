package hotstuff

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"errors"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cypherium/cypher/crypto"
)

func workerTestStatement() STARKQCStatement {
	return STARKQCStatement{PublicKeys: [][]byte{make([]byte, mldsa.MLDSA44PublicKeySize), make([]byte, mldsa.MLDSA44PublicKeySize)}}
}

func TestSTARKWorkerVerificationCacheBindsInput(t *testing.T) {
	var calls int
	invalid := errors.New("invalid proof")
	backend := newSTARKQCBackend(func(_ context.Context, op string, input []byte, limit int) ([]byte, error) {
		calls++
		if op != "verify" || limit != 0 {
			t.Fatalf("unexpected worker operation %q/%d", op, limit)
		}
		if input[len(input)-1] == 0 {
			return nil, invalid
		}
		return nil, nil
	})
	statement := workerTestStatement()
	for i := 0; i < 2; i++ {
		if err := backend.Verify(statement, []byte{1}); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Fatalf("duplicate valid proof ran %d workers", calls)
	}
	statement.Digest[0] = 1
	if err := backend.Verify(statement, []byte{1}); err != nil {
		t.Fatal(err)
	}
	statement.PublicKeys[0][0] = 1
	if err := backend.Verify(statement, []byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := backend.Verify(statement, []byte{2}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := backend.Verify(statement, []byte{0}); !errors.Is(err, invalid) {
			t.Fatalf("invalid proof: %v", err)
		}
	}
	if calls != 6 {
		t.Fatalf("changed or invalid verification input reused cache: %d calls", calls)
	}
}

func TestSTARKWorkerVerificationCacheIsBounded(t *testing.T) {
	var calls int
	backend := newSTARKQCBackend(func(context.Context, string, []byte, int) ([]byte, error) {
		calls++
		return nil, nil
	})
	statement := workerTestStatement()
	for i := 0; i <= maxVerifiedSTARKQCs; i++ {
		if err := backend.Verify(statement, []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := backend.Verify(statement, []byte{0}); err != nil {
		t.Fatal(err)
	}
	if calls != maxVerifiedSTARKQCs+2 {
		t.Fatalf("old cache entry was not evicted: %d workers", calls)
	}
}

func TestSTARKWorkerCancellationReleasesSharedSlot(t *testing.T) {
	started := make(chan struct{})
	var calls atomic.Int32
	backend := newSTARKQCBackend(func(ctx context.Context, op string, _ []byte, _ int) ([]byte, error) {
		calls.Add(1)
		if op == "prove" {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return nil, nil
	})
	statement := workerTestStatement()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	finished := make(chan error, 1)
	go func() {
		_, err := backend.Prove(ctx, statement, make([]byte, 2*mldsa.MLDSA44SignatureSize))
		finished <- err
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("prover did not start")
	}
	queued, stop := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer stop()
	if err := backend.VerifyContext(queued, statement, []byte{1}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("queued verifier did not honor deadline: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatal("proving and verification workers ran concurrently")
	}
	cancel()
	if err := <-finished; !errors.Is(err, context.Canceled) {
		t.Fatalf("prover cancellation: %v", err)
	}
	if err := backend.Verify(statement, []byte{1}); err != nil {
		t.Fatalf("chain verification retained local cancellation: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatal("cancelled verification was cached")
	}
}

func TestSTARKWorkerConcurrentDuplicateVerification(t *testing.T) {
	var calls atomic.Int32
	backend := newSTARKQCBackend(func(context.Context, string, []byte, int) ([]byte, error) {
		calls.Add(1)
		time.Sleep(10 * time.Millisecond)
		return nil, nil
	})
	statement := workerTestStatement()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := backend.Verify(statement, []byte{1}); err != nil {
				t.Errorf("verification failed: %v", err)
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("duplicate verification ran %d workers", calls.Load())
	}
}

// This opt-in check uses a separately built, embedded Rust worker. It generates
// fresh native ML-DSA witnesses, rather than accepting a prebuilt proof fixture.
func TestSTARKWorkerWithFreshMLDSAWitness(t *testing.T) {
	binary := os.Getenv("CPH_STARK_QC_TEST_BINARY")
	if binary == "" {
		t.Skip("requires CPH_STARK_QC_TEST_BINARY pointing to a make cypher build")
	}
	count := 2
	if value := os.Getenv("CPH_STARK_QC_TEST_SIGNERS"); value != "" {
		var err error
		count, err = strconv.Atoi(value)
		if err != nil || count < 2 || count > maxDualQCSigners {
			t.Fatal("invalid CPH_STARK_QC_TEST_SIGNERS")
		}
	}
	backend, err := openSTARKQCWorker(binary, STARKQCWorkerCommand)
	if err != nil {
		t.Fatal(err)
	}
	statement := STARKQCStatement{Digest: crypto.Keccak256Hash([]byte("CPH-STARK-WORKER-REGRESSION-v1"))}
	var signatures []byte
	for i := 0; i < count; i++ {
		key, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{byte(i + 1)}, 32))
		if err != nil {
			t.Fatal(err)
		}
		signature, err := key.SignDeterministic(statement.Digest[:], &mldsa.Options{Context: PQVoteTContext})
		if err != nil {
			t.Fatal(err)
		}
		if err := mldsa.Verify(key.PublicKey(), statement.Digest[:], signature, &mldsa.Options{Context: PQVoteTContext}); err != nil {
			t.Fatal(err)
		}
		statement.PublicKeys = append(statement.PublicKeys, key.PublicKey().Bytes())
		signatures = append(signatures, signature...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	start := time.Now()
	proof, err := backend.Prove(ctx, statement, signatures)
	if err != nil {
		t.Fatal(err)
	}
	proving := time.Since(start)
	start = time.Now()
	if err := backend.VerifyContext(ctx, statement, proof); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d native signatures, %d proof bytes, proving %s, independent verification %s", count, len(proof), proving, time.Since(start))
	wrongDigest := statement
	wrongDigest.Digest[0] ^= 1
	if err := backend.VerifyContext(ctx, wrongDigest, proof); err == nil {
		t.Fatal("proof accepted a different digest")
	}
	wrongOrder := statement
	wrongOrder.PublicKeys = append([][]byte{}, statement.PublicKeys...)
	wrongOrder.PublicKeys[0], wrongOrder.PublicKeys[1] = wrongOrder.PublicKeys[1], wrongOrder.PublicKeys[0]
	if err := backend.VerifyContext(ctx, wrongOrder, proof); err == nil {
		t.Fatal("proof accepted different signer order")
	}
	if err := backend.VerifyContext(ctx, statement, append(bytes.Clone(proof), 0)); err == nil {
		t.Fatal("proof accepted trailing bytes")
	}
	corrupt := bytes.Clone(proof)
	corrupt[len(corrupt)/2] ^= 1
	if err := backend.VerifyContext(ctx, statement, corrupt); err == nil {
		t.Fatal("corrupted proof accepted")
	}
	// A real proving process must stop at its local deadline, and a following
	// chain verification must remain usable after that cancellation.
	short, stop := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer stop()
	if _, err := backend.Prove(short, statement, signatures); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("real prover did not honor cancellation: %v", err)
	}
	if err := backend.Verify(statement, proof); err != nil {
		t.Fatalf("local cancellation affected later verification: %v", err)
	}
}
