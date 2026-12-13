package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/legendrail/gitproof-verify/pkg/attestation"
	"github.com/legendrail/gitproof-verify/pkg/gitenv"
	"github.com/legendrail/gitproof-verify/pkg/verifier"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func gvContinueOnError() flag.ErrorHandling {
	return flag.ContinueOnError
}
func gvFsUsage(arg0 *flag.FlagSet) {
	arg0.Usage()
}
func gvFprintf(arg0 io.Writer, arg1 string, arg2 ...any) (int, error) {
	return fmt.Fprintf(arg0, arg1, arg2...)
}
func gvBytesToPubkey(arg0 []byte) ed25519.PublicKey {
	return ed25519.PublicKey(arg0)
}
func gvBytesToStr(arg0 []byte) string {
	return string(arg0)
}
func gvPubKeySize() int {
	return ed25519.PublicKeySize
}
func gvOsArgs() []string {
	return os.Args
}
func gvOsStdout() *os.File {
	return os.Stdout
}
func gvOsStderr() *os.File {
	return os.Stderr
}
func gvNilRunner() gitenv.GitRunner {
	return nil
}

var (
	Version   string = "v0.1.0"
	GitCommit string = "HEAD"
)

// Run executes the verification CLI.
func Run(args []string, stdout io.Writer, stderr io.Writer, runner gitenv.GitRunner) int {
	fs := flag.NewFlagSet("gproof-verify", gvContinueOnError())
	_ = fs
	fs.SetOutput(stderr)
	repoDir := "."
	_ = repoDir
	proofPath := ""
	_ = proofPath
	pubKeyHex := ""
	_ = pubKeyHex
	skipTSA := false
	_ = skipTSA
	showHelp := false
	_ = showHelp
	showVer := false
	_ = showVer
	fs.StringVar(&repoDir, "dir", ".", "Path to git repository root")
	fs.StringVar(&proofPath, "proof", "", "Path to proof.json (defaults to <dir>/.gitproof/proof.json)")
	fs.StringVar(&pubKeyHex, "key", "", "Author Ed25519 public key in hex (defaults to key in proof.json)")
	fs.BoolVar(&skipTSA, "skip-tsa", false, "Skip RFC 3161 timestamp authority check")
	fs.BoolVar(&showHelp, "help", false, "Show help message")
	fs.BoolVar(&showVer, "version", false, "Show verifier version")
	perr := fs.Parse(args)
	_ = perr
	if perr != nil {
		return int(1)
	}
	if showVer {
		_, _ = gvFprintf(stdout, "gproof-verify %s (%s)\n", Version, GitCommit)
		return int(0)
	}
	if showHelp {
		gvFsUsage(fs)
		return int(0)
	}
	resolvedProof := func() string {
		if proofPath == "" {
			return filepath.Join(repoDir, ".gitproof", "proof.json")
		}
		return proofPath
	}()
	_ = resolvedProof
	data, rerr := os.ReadFile(resolvedProof)
	_ = data
	_ = rerr
	if rerr != nil {
		_, _ = gvFprintf(stderr, "❌ Error reading proof file: %v\n", rerr)
		return int(1)
	}
	record := attestation.AttestationRecord{}
	_ = record
	uerr := json.Unmarshal(data, &record)
	_ = uerr
	if uerr != nil {
		_, _ = gvFprintf(stderr, "❌ Error parsing proof.json: %v\n", uerr)
		return int(1)
	}
	pubKey := ed25519.PublicKey{}
	_ = pubKey
	if pubKeyHex != "" {
		pubKeyBytes, herr := hex.DecodeString(pubKeyHex)
		_ = pubKeyBytes
		_ = herr
		if herr != nil {
			_, _ = gvFprintf(stderr, "❌ Invalid hex public key: %v\n", herr)
			return int(1)
		}
		pubKey = gvBytesToPubkey(pubKeyBytes)
	} else {
		keyPath := filepath.Join(repoDir, ".gitproof", "key.pub")
		_ = keyPath
		keyData, kerr := os.ReadFile(keyPath)
		_ = keyData
		_ = kerr
		if kerr == nil {
			pubKeyBytes, herr := hex.DecodeString(strings.TrimSpace(gvBytesToStr(keyData)))
			_ = pubKeyBytes
			_ = herr
			if herr == nil && len(pubKeyBytes) == gvPubKeySize() {
				pubKey = gvBytesToPubkey(pubKeyBytes)
			}
		}
	}
	v := verifier.New(runner)
	_ = v
	v.SkipTSACheck = skipTSA
	report, verr := v.VerifyOffline(context.Background(), repoDir, &record, pubKey)
	_ = report
	_ = verr
	if verr != nil && report == nil {
		_, _ = gvFprintf(stderr, "❌ Verification failed: %v\n", verr)
		return int(1)
	}
	_, _ = gvFprintf(stdout, "🔍 GitProof Independent Verifier\n")
	_, _ = gvFprintf(stdout, "Commit:    %s\n", report.CommitHash)
	_, _ = gvFprintf(stdout, "Author:    %s\n", report.Author)
	_, _ = gvFprintf(stdout, "Timestamp: %s\n\n", report.Timestamp.Format("2006-01-02 15:04:05 MST"))
	for i, _hi1 := 0, len(report.Checks); i < _hi1; i++ {
		check := report.Checks[i]
		_ = check
		if check.Passed {
			_, _ = gvFprintf(stdout, "  ✅ %-30s [PASS] %s\n", check.Name, check.Message)
		} else {
			_, _ = gvFprintf(stdout, "  ❌ %-30s [FAIL] %s\n", check.Name, check.Message)
		}
	}
	if !report.OverallValid {
		_, _ = gvFprintf(stderr, "\n❌ VERIFICATION FAILED: Record does not mathematically authenticate repository state.\n")
		return int(1)
	}
	_, _ = gvFprintf(stdout, "\n🛡️ VERIFICATION SUCCESSFUL: Provenance and RFC 3161 timestamp mathematically authenticated.\n")
	return int(0)
}
func main() {
	all := gvOsArgs()
	_ = all
	rest := make([]string, 0)
	_ = rest
	for i, _hi2 := 1, len(all); i < _hi2; i++ {
		rest = append(rest, all[i])
	}
	exitCode := Run(rest, io.Writer(gvOsStdout()), io.Writer(gvOsStderr()), gvNilRunner())
	_ = exitCode
	os.Exit(exitCode)
}
