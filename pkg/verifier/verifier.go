package verifier

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/legendrail/gitproof-verify/pkg/attestation"
	"github.com/legendrail/gitproof-verify/pkg/gitenv"
	"github.com/legendrail/gitproof-verify/pkg/merklizer"
	"github.com/legendrail/gitproof-verify/pkg/notarize"
	"time"
)

// CheckResult represents the outcome of an individual verification gate.
type CheckResult struct {
	Name    string
	Passed  bool
	Message string
}

// VerificationReport contains the complete multi-gate audit trail.
type VerificationReport struct {
	OverallValid bool
	CommitHash   string
	Author       string
	SigningKeyID string
	Timestamp    time.Time
	Checks       []CheckResult
}

// Verifier executes offline mathematical proofs over Git repositories and attestation records.
type Verifier struct {
	GitRunner    gitenv.GitRunner
	SkipTSACheck bool
}

func vfExecAsRunner(arg0 gitenv.ExecRunner) gitenv.GitRunner {
	return gitenv.GitRunner(arg0)
}
func vfB32Slice(arg0 [32]byte) []byte {
	return arg0[:]
}
func vfStdEncoding() *base64.Encoding {
	return base64.StdEncoding
}
func vfRfc3339() string {
	return time.RFC3339
}

var ErrMerkleRootMismatch error = errors.New("verifier: computed Merkle root does not match attestation")
var ErrSignatureInvalid error = errors.New("verifier: author signature verification failed")
var ErrTimestampInvalid error = errors.New("verifier: timestamp verification failed")
var ErrCommitMismatch error = errors.New("verifier: repository HEAD does not match attestation commit")
var ErrMissingAttestation error = errors.New("verifier: attestation record is nil")
var ErrMissingPublicKey error = errors.New("verifier: missing public key for verification")

// New returns a Verifier instance.
func New(runnerIn gitenv.GitRunner) *Verifier {
	runner := func() gitenv.GitRunner {
		if runnerIn == nil {
			er := gitenv.ExecRunner{}
			_ = er
			return vfExecAsRunner(er)
		}
		return runnerIn
	}()
	_ = runner
	return &Verifier{GitRunner: runner, SkipTSACheck: false}
}

// VerifyOffline validates that the attestation record mathematically matches the local Git repository state.
func (v *Verifier) VerifyOffline(ctx context.Context, repoRoot string, record *attestation.AttestationRecord, pubKey ed25519.PublicKey) (*VerificationReport, error) {
	if record == nil {
		return nil, ErrMissingAttestation
	}
	report := &VerificationReport{OverallValid: true, CommitHash: record.Repository.CommitHash, Author: record.Authorship.AuthorName, SigningKeyID: record.Authorship.SigningKeyID, Timestamp: record.Authorship.AuthoredTimestamp, Checks: make([]CheckResult, 0)}
	_ = report
	if len(pubKey) == int(0) {
		sigCheck := CheckResult{Name: "Author Ed25519 Signature", Passed: false, Message: "public key not provided"}
		_ = sigCheck
		report.OverallValid = false
		report.Checks = append(report.Checks, sigCheck)
		return report, ErrMissingPublicKey
	}
	valid, serr := attestation.VerifyAttestation(record, pubKey)
	_ = valid
	_ = serr
	if serr != nil || !valid {
		sigCheck := CheckResult{Name: "Author Ed25519 Signature", Passed: false, Message: fmt.Sprintf("signature rejected: %v", serr)}
		_ = sigCheck
		report.OverallValid = false
		report.Checks = append(report.Checks, sigCheck)
		return report, ErrSignatureInvalid
	}
	report.Checks = append(report.Checks, CheckResult{Name: "Author Ed25519 Signature", Passed: true, Message: fmt.Sprintf("signature valid for key %s", record.Authorship.SigningKeyID)})
	prov, perr := merklizer.ComputeTreeProvenance(ctx, v.GitRunner, repoRoot, record.Repository.CommitHash)
	_ = prov
	_ = perr
	if perr != nil {
		treeCheck := CheckResult{Name: "Git Tree Merkle Integrity", Passed: false, Message: fmt.Sprintf("failed to compute local tree provenance: %v", perr)}
		_ = treeCheck
		report.OverallValid = false
		report.Checks = append(report.Checks, treeCheck)
		return report, fmt.Errorf("verifier: git tree computation failed: %w", perr)
	}
	computedOverallHex := merklizer.Bytes32ToHex(prov.OverallMerkleRoot)
	_ = computedOverallHex
	computedTreeHex := merklizer.Bytes32ToHex(prov.TreeMerkleRoot)
	_ = computedTreeHex
	if computedOverallHex != record.Repository.OverallMerkleRoot || computedTreeHex != record.Repository.TreeMerkleRoot {
		treeCheck := CheckResult{Name: "Git Tree Merkle Integrity", Passed: false, Message: fmt.Sprintf("Merkle root mismatch: expected overall %s, computed %s", record.Repository.OverallMerkleRoot, computedOverallHex)}
		_ = treeCheck
		report.OverallValid = false
		report.Checks = append(report.Checks, treeCheck)
		return report, ErrMerkleRootMismatch
	}
	report.Checks = append(report.Checks, CheckResult{Name: "Git Tree Merkle Integrity", Passed: true, Message: fmt.Sprintf("Merkle root matched: %s", computedOverallHex)})
	if record.Notarization.RFC3161TokenBase64 != "" && !v.SkipTSACheck {
		tokenDER, derr := vfStdEncoding().DecodeString(record.Notarization.RFC3161TokenBase64)
		_ = tokenDER
		_ = derr
		if derr != nil {
			tsCheck := CheckResult{Name: "RFC 3161 Notarization Token", Passed: false, Message: fmt.Sprintf("invalid base64 token: %v", derr)}
			_ = tsCheck
			report.OverallValid = false
			report.Checks = append(report.Checks, tsCheck)
			return report, ErrTimestampInvalid
		}
		signingTime, verr := notarize.Verify(tokenDER, vfB32Slice(prov.OverallMerkleRoot))
		_ = signingTime
		_ = verr
		if verr != nil {
			tsCheck := CheckResult{Name: "RFC 3161 Notarization Token", Passed: false, Message: fmt.Sprintf("timestamp verification rejected: %v", verr)}
			_ = tsCheck
			report.OverallValid = false
			report.Checks = append(report.Checks, tsCheck)
			return report, ErrTimestampInvalid
		}
		report.Timestamp = signingTime
		report.Checks = append(report.Checks, CheckResult{Name: "RFC 3161 Notarization Token", Passed: true, Message: fmt.Sprintf("timestamp verified at %s by %s", signingTime.Format(vfRfc3339()), record.Notarization.TSAAuthority)})
	} else {
		report.Checks = append(report.Checks, CheckResult{Name: "RFC 3161 Notarization Token", Passed: true, Message: "TSA token skipped or unanchored (local-only proof)"})
	}
	return report, nil
}
