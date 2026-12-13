package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/legendrail/gitproof-verify/pkg/attestation"
	"github.com/legendrail/gitproof-verify/pkg/merklizer"
)

type mockCLIGitRunner struct {
	responses map[string]string
}

func (m *mockCLIGitRunner) RunGit(_ context.Context, _ string, args ...string) (string, error) {
	key := args[0]
	if len(args) > 1 {
		key = args[0] + " " + args[1]
	}
	if resp, ok := m.responses[key]; ok {
		return resp, nil
	}
	return "", nil
}

func writeSignedFixture(t *testing.T, dir string, runner *mockCLIGitRunner, tamperRoot bool) string {
	t.Helper()
	pub, priv, err := attestation.GenerateKeyPair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	prov, err := merklizer.ComputeTreeProvenance(context.Background(), runner, dir, "commit_abc")
	if err != nil {
		t.Fatalf("provenance: %v", err)
	}
	overallHex := merklizer.Bytes32ToHex(prov.OverallMerkleRoot)
	treeHex := merklizer.Bytes32ToHex(prov.TreeMerkleRoot)
	if tamperRoot {
		overallHex = strings.Repeat("0", 64)
	}

	rec := &attestation.AttestationRecord{
		Version: "1.0",
		Repository: attestation.RepositoryInfo{
			CommitHash:        "commit_abc",
			TreeHash:          "tree_def",
			TreeMerkleRoot:    treeHex,
			OverallMerkleRoot: overallHex,
		},
		Authorship: attestation.AuthorshipInfo{
			AuthorName:        "Justin Grant",
			AuthorEmail:       "justin@legendrail.com",
			AuthoredTimestamp: time.Date(2026, 10, 14, 21, 30, 0, 0, time.UTC),
		},
	}
	if err := attestation.SignAttestation(rec, priv); err != nil {
		t.Fatalf("sign: %v", err)
	}
	raw, err := rec.MarshalIndent()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	gpDir := filepath.Join(dir, ".gitproof")
	if err := os.MkdirAll(gpDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(gpDir, "proof.json"), raw, 0o600); err != nil {
		t.Fatalf("write proof.json: %v", err)
	}
	pubHex := hex.EncodeToString(pub)
	if err := os.WriteFile(filepath.Join(gpDir, "key.pub"), []byte(pubHex+"\n"), 0o600); err != nil {
		t.Fatalf("write key.pub: %v", err)
	}
	return pubHex
}

func newMockCLIRunner() *mockCLIGitRunner {
	return &mockCLIGitRunner{
		responses: map[string]string{
			"rev-parse commit_abc":        "commit_abc",
			"rev-parse commit_abc^{tree}": "tree_def",
			"ls-tree -r":                  "100644 blob blob_1\tREADME.md\x00",
			"log -1":                      "Justin Grant\x00justin@legendrail.com\x001700000000\x00Justin Grant\x00justin@legendrail.com\x001700000000\x00parent",
		},
	}
}

func TestCLI_Version(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run([]string{"-version"}, &stdout, &stderr, nil)
	if code != 0 {
		t.Fatalf("expected code 0, got %d", code)
	}
	if !strings.Contains(stdout.String(), "gproof-verify") {
		t.Errorf("expected version output, got: %s", stdout.String())
	}
}

func TestCLI_HelpAndBadFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run([]string{"-help"}, &stdout, &stderr, nil)
	if code != 0 {
		t.Fatalf("expected code 0, got %d", code)
	}

	code = Run([]string{"-definitely-not-a-flag"}, &stdout, &stderr, nil)
	if code != 1 {
		t.Fatalf("expected code 1 on unknown flag, got %d", code)
	}
}

func TestCLI_MissingAndMalformedFiles(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run([]string{"-proof", "non-existent-proof.json"}, &stdout, &stderr, nil)
	if code != 1 {
		t.Fatalf("expected code 1 on missing proof file, got %d", code)
	}
	if !strings.Contains(stderr.String(), "Error reading proof file") {
		t.Errorf("expected error message in stderr, got: %s", stderr.String())
	}

	badJSON := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badJSON, []byte("{not-json"), 0o600); err != nil {
		t.Fatalf("write bad json: %v", err)
	}
	stderr.Reset()
	code = Run([]string{"-proof", badJSON}, &stdout, &stderr, nil)
	if code != 1 || !strings.Contains(stderr.String(), "Error parsing proof.json") {
		t.Fatalf("expected parse error, got code=%d stderr=%s", code, stderr.String())
	}
}

func TestCLI_VerifySuccessAndFailurePaths(t *testing.T) {
	runner := newMockCLIRunner()
	dir := t.TempDir()
	pubHex := writeSignedFixture(t, dir, runner, false)

	// 1. Default proof.json and key.pub discovery via -dir
	var stdout, stderr bytes.Buffer
	code := Run([]string{"-dir", dir, "-skip-tsa"}, &stdout, &stderr, runner)
	if code != 0 {
		t.Fatalf("expected code 0, got %d (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "VERIFICATION SUCCESSFUL") {
		t.Errorf("expected success banner, got: %s", stdout.String())
	}

	// 2. Explicit -key hex flag
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"-dir", dir, "-key", pubHex, "-skip-tsa"}, &stdout, &stderr, runner)
	if code != 0 {
		t.Fatalf("expected code 0 with explicit -key, got %d", code)
	}

	// 3. Invalid hex in -key
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"-dir", dir, "-key", "not_valid_hex!!!"}, &stdout, &stderr, runner)
	if code != 1 || !strings.Contains(stderr.String(), "Invalid hex public key") {
		t.Fatalf("expected invalid hex error, got code=%d stderr=%s", code, stderr.String())
	}

	// 4. Tampered Merkle root produces report with [FAIL] check and exit code 1
	tamperedDir := t.TempDir()
	_ = writeSignedFixture(t, tamperedDir, runner, true)
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"-dir", tamperedDir}, &stdout, &stderr, runner)
	if code != 1 {
		t.Fatalf("expected code 1 on tampered fixture, got %d", code)
	}
	if !strings.Contains(stdout.String(), "[FAIL]") || !strings.Contains(stderr.String(), "VERIFICATION FAILED") {
		t.Errorf("expected FAIL output, got stdout=%s stderr=%s", stdout.String(), stderr.String())
	}
}

func TestCLI_MainSubprocess(t *testing.T) {
	if os.Getenv("GPROOF_TEST_MAIN") == "1" {
		os.Args = []string{"gproof-verify", "-version"}
		main()
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestCLI_MainSubprocess$")
	cmd.Env = append(os.Environ(), "GPROOF_TEST_MAIN=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("main subprocess failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "gproof-verify") {
		t.Errorf("expected version output from main(), got: %s", string(out))
	}
}
