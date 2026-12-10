package hotstuff

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/log"
	"github.com/cypherium/cypher/params"
)

const starkQCWorkerProfile = "cph-stark-qc-mldsa44-object-trial-v1"

// STARKQCWorkerCommand is the private subprocess command in the Cypherium CLI.
const STARKQCWorkerCommand = "_stark-qc-worker"

var embeddedSTARKQCWorker bool

// UseEmbeddedSTARKQCWorker is called during CLI initialization when the worker is linked in.
func UseEmbeddedSTARKQCWorker() {
	embeddedSTARKQCWorker = true
}

// OpenConfiguredSTARKQCWorker selects the verifier for a scheduled STARK fork.
func OpenConfiguredSTARKQCWorker() (STARKQCBackend, error) {
	var path, command string
	if embeddedSTARKQCWorker {
		// Keep the worker bound to the running Linux executable through deployments
		// that replace the installed cypher file before restarting the node.
		path, command = "/proc/self/exe", STARKQCWorkerCommand
	} else {
		path = os.Getenv("CPH_STARK_QC_WORKER")
		if path == "" {
			return STARKQCBackend{}, errors.New("pqStarkQCBlock requires a STARK QC verifier")
		}
	}
	backend, err := openSTARKQCWorker(path, command)
	if err != nil {
		return STARKQCBackend{}, fmt.Errorf("load STARK QC worker: %w", err)
	}
	return backend, nil
}

type STARKQCProver func(ctx context.Context, statement STARKQCStatement, signatures []byte) ([]byte, error)

type STARKQCContextVerifier func(ctx context.Context, statement STARKQCStatement, proof []byte) error

type STARKQCBackend struct {
	Verify        STARKQCVerifier
	VerifyContext STARKQCContextVerifier
	Prove         STARKQCProver
}

type starkQCProvingApplication interface {
	STARKQCProver(height uint64) STARKQCProver
}

type starkQCContextVerificationApplication interface {
	STARKQCContextVerifier(height uint64) STARKQCContextVerifier
}

type starkQCResult struct {
	certificate []byte
	err         error
}

type starkDecideJob struct {
	view     *View
	message  *HotstuffMessage
	started  time.Time
	cancel   context.CancelFunc
	done     chan starkQCResult
	obsolete bool
}

// Leave time for the optional rollout to publish the native QC on a timeout.
const starkQCFinalizeReserve = 5 * time.Second

func (hsm *HotstuffProtocolManager) startSTARKDecide(v *View, msg *HotstuffMessage) bool {
	app, ok := hsm.app.(starkQCProvingApplication)
	if !ok || hsm.starkWork != nil {
		return false
	}
	verify := hsm.starkQCVerifier(v.number)
	prove := app.STARKQCProver(v.number)
	deadline := v.createdAt.Add(params.PaceMakerTimeout - starkQCFinalizeReserve)
	if verify == nil || prove == nil || !time.Now().Before(deadline) {
		return false
	}
	statement, err := newSTARKQCStatement(msg.DataC, v.proposedTState, v.groupPublicKey, hsm.pqCommitteeForView(v), v.number)
	if err != nil {
		return false
	}
	qc := msg.pqCertificate()
	if pqQCCount(qc) != len(statement.PublicKeys) {
		return false
	}
	statement.SignerMask = bytes.Clone(statement.SignerMask)
	for i, key := range statement.PublicKeys {
		statement.PublicKeys[i] = bytes.Clone(key)
	}
	signatures := bytes.Clone(qc[pqQCPrefixSize:])
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	job := &starkDecideJob{view: v, message: msg, started: time.Now(), cancel: cancel, done: make(chan starkQCResult, 1)}
	hsm.starkWork = job
	go func() {
		proof, err := prove(ctx, statement, signatures)
		var certificate []byte
		if err == nil {
			certificate, err = types.EncodeSTARKQC(proof)
		}
		if err == nil {
			if app, ok := hsm.app.(starkQCContextVerificationApplication); ok && app.STARKQCContextVerifier(v.number) != nil {
				err = app.STARKQCContextVerifier(v.number)(ctx, statement, proof)
			} else if err = ctx.Err(); err == nil {
				err = verify(statement, proof)
			}
		}
		if err == nil {
			err = ctx.Err()
		}
		job.done <- starkQCResult{certificate: certificate, err: err}
	}()
	return true
}

func (hsm *HotstuffProtocolManager) cancelSTARKDecide() {
	if job := hsm.starkWork; job != nil {
		job.obsolete = true
		job.cancel()
	}
}

func (hsm *HotstuffProtocolManager) pollSTARKDecide(head uint64) error {
	job := hsm.starkWork
	if job == nil {
		return nil
	}
	v := job.view
	if v.number <= head || hsm.views[v.hash] != v || v.number != hsm.app.CurrentN() {
		hsm.cancelSTARKDecide()
	}
	select {
	case result := <-job.done:
		hsm.starkWork = nil
		job.cancel()
		if job.obsolete {
			return nil
		}
		state, leader, number := hsm.app.CurrentState()
		if number != v.number || leader != v.leaderId || crypto.Keccak256Hash([]byte(leader), state) != v.hash {
			return nil
		}
		elapsed := time.Since(job.started)
		if result.err == nil {
			job.message.PqQC = &result.certificate
			log.Info("STARK QC proof ready", "number", v.number, "elapsed", elapsed, "qcBytes", len(result.certificate))
		} else {
			log.Warn("Using native QC after STARK proving attempt", "number", v.number, "elapsed", elapsed, "err", result.err)
		}
		v.leaderMsg[MsgDecide] = job.message
		return hsm.broadcastDecide(v, job.message)
	default:
		return nil
	}
}

// OpenSTARKQCWorker binds the node to a locally provisioned rehearsal worker.
// The executable must be the same reviewed build on all participating nodes.
func OpenSTARKQCWorker(path string) (STARKQCBackend, error) {
	return openSTARKQCWorker(path, "")
}

func openSTARKQCWorker(path, command string) (STARKQCBackend, error) {
	if !filepath.IsAbs(path) {
		return STARKQCBackend{}, fmt.Errorf("CPH_STARK_QC_WORKER must name an absolute executable path")
	}
	probe, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	profile, err := runSTARKQCWorker(probe, path, command, "profile", nil, 128)
	if err != nil {
		return STARKQCBackend{}, err
	}
	if string(bytes.TrimSpace(profile)) != starkQCWorkerProfile {
		return STARKQCBackend{}, fmt.Errorf("unexpected STARK QC worker profile")
	}
	return newSTARKQCBackend(func(ctx context.Context, op string, input []byte, limit int) ([]byte, error) {
		return runSTARKQCWorker(ctx, path, command, op, input, limit)
	}), nil
}

const maxVerifiedSTARKQCs = 32

// One worker at a time bounds memory use. Cache only successful verification;
// invalid proofs and interrupted local proving attempts never enter the cache.
func newSTARKQCBackend(run func(context.Context, string, []byte, int) ([]byte, error)) STARKQCBackend {
	slot := make(chan struct{}, 1)
	enter := func(ctx context.Context) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case slot <- struct{}{}:
			return nil
		}
	}
	var cacheMu sync.Mutex
	verified := make(map[[32]byte]struct{})
	var order [][32]byte
	cached := func(key [32]byte) bool {
		cacheMu.Lock()
		defer cacheMu.Unlock()
		_, ok := verified[key]
		return ok
	}
	verify := func(ctx context.Context, statement STARKQCStatement, proof []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		input, err := starkQCWorkerInput(statement, proof)
		if err != nil {
			return err
		}
		key := crypto.Keccak256Hash(input)
		if cached(key) {
			return nil
		}
		if err := enter(ctx); err != nil {
			return err
		}
		defer func() { <-slot }()
		if cached(key) {
			return nil
		}
		if _, err := run(ctx, "verify", input, 0); err != nil {
			return err
		}
		cacheMu.Lock()
		if len(order) == maxVerifiedSTARKQCs {
			delete(verified, order[0])
			order = order[1:]
		}
		verified[key] = struct{}{}
		order = append(order, key)
		cacheMu.Unlock()
		return nil
	}
	return STARKQCBackend{
		// Chain validation has no wall-clock validity rule. Only optional local
		// proof construction uses a deadline and falls back to the native QC.
		Verify: func(statement STARKQCStatement, proof []byte) error {
			return verify(context.Background(), statement, proof)
		},
		VerifyContext: verify,
		Prove: func(ctx context.Context, statement STARKQCStatement, signatures []byte) ([]byte, error) {
			if len(signatures) != len(statement.PublicKeys)*mldsa.MLDSA44SignatureSize {
				return nil, fmt.Errorf("STARK QC witness signature count mismatch")
			}
			input, err := starkQCWorkerInput(statement, signatures)
			if err != nil {
				return nil, err
			}
			if err := enter(ctx); err != nil {
				return nil, err
			}
			defer func() { <-slot }()
			return run(ctx, "prove", input, types.MaxSTARKQCSize)
		},
	}
}

func starkQCWorkerInput(statement STARKQCStatement, payload []byte) ([]byte, error) {
	count := len(statement.PublicKeys)
	if count < 2 || count > maxDualQCSigners || len(payload) == 0 || len(payload) > types.MaxSTARKQCSize {
		return nil, ErrInvalidPQQC
	}
	input := make([]byte, 0, len(statement.Digest)+1+count*mldsa.MLDSA44PublicKeySize+len(payload))
	input = append(input, statement.Digest[:]...)
	input = append(input, byte(count))
	for _, key := range statement.PublicKeys {
		if len(key) != mldsa.MLDSA44PublicKeySize {
			return nil, ErrInvalidPQQC
		}
		input = append(input, key...)
	}
	return append(input, payload...), nil
}

type limitedWorkerOutput struct {
	buffer bytes.Buffer
	limit  int
}

func (w *limitedWorkerOutput) Write(p []byte) (int, error) {
	if len(p) > w.limit-w.buffer.Len() {
		return 0, fmt.Errorf("STARK QC worker output exceeds %d bytes", w.limit)
	}
	return w.buffer.Write(p)
}

func runSTARKQCWorker(ctx context.Context, path, command, op string, input []byte, outputLimit int) ([]byte, error) {
	args := []string{op}
	if command != "" {
		args = []string{command, op}
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdin = bytes.NewReader(input)
	// The proof worker only needs these inputs. It does not inherit node secrets.
	cmd.Env = []string{"LC_ALL=C"}
	var output = limitedWorkerOutput{limit: outputLimit}
	var diagnostics = limitedWorkerOutput{limit: 4096}
	cmd.Stdout, cmd.Stderr = &output, &diagnostics
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if diagnostics.buffer.Len() > 0 {
			return nil, fmt.Errorf("STARK QC worker %s: %w (%s)", op, err, bytes.TrimSpace(diagnostics.buffer.Bytes()))
		}
		return nil, fmt.Errorf("STARK QC worker %s: %w", op, err)
	}
	if outputLimit > 0 && output.buffer.Len() == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	return output.buffer.Bytes(), nil
}
