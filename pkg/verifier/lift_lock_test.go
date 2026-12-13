package verifier_test

import (
	"bytes"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const goastVersionPin = "v1.6.0"

// TestLiftLock_EveryGoFileHasOCamlSource enforces 100% OCaml lift coverage
// across gitproof-verify: every non-test .go file must have sibling .ml and .mli
// sources, and when goast v1.6.0 is available, compiling each (.mli, .ml) pair
// must reproduce the checked-in .go file byte-for-byte.
func TestLiftLock_EveryGoFileHasOCamlSource(t *testing.T) {
	goastBin := findPinnedGoast()
	fset := token.NewFileSet()
	checked := 0

	err := filepath.WalkDir("../..", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == ".fst" || name == "vendor" || name == "dist" || name == "bin" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		checked++
		base := strings.TrimSuffix(path, ".go")
		mlPath := base + ".ml"
		mliPath := base + ".mli"

		if _, err := os.Stat(mlPath); err != nil {
			t.Errorf("unlifted Go file %s: missing %s (%v)", path, mlPath, err)
			return nil
		}
		if _, err := os.Stat(mliPath); err != nil {
			t.Errorf("unlifted Go file %s: missing %s (%v)", path, mliPath, err)
			return nil
		}

		goBytes, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		f, err := parser.ParseFile(fset, path, goBytes, parser.PackageClauseOnly)
		if err != nil {
			t.Fatalf("parse package clause of %s: %v", path, err)
		}

		if goastBin != "" {
			tmpOut := filepath.Join(t.TempDir(), filepath.Base(path))
			cmd := exec.Command(goastBin, "compile", "-pkg", f.Name.Name, "-o", tmpOut, mliPath, mlPath)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Errorf("goast compile %s failed: %v\n%s", mlPath, err, string(out))
				return nil
			}
			genBytes, err := os.ReadFile(filepath.Clean(tmpOut))
			if err != nil {
				t.Fatalf("read generated %s: %v", tmpOut, err)
			}
			if !bytes.Equal(goBytes, genBytes) {
				t.Errorf("lift-regen drift in %s: regenerate from %s + %s with goast %s", path, mliPath, mlPath, goastVersionPin)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}
	if checked < 9 {
		t.Fatalf("lift-lock checked %d non-test Go files, expected >= 9", checked)
	}
	t.Logf("lift-lock: %d/%d non-test Go files verified (goast=%q)", checked, checked, goastBin)
}

func findPinnedGoast() string {
	candidates := []string{}
	if env := os.Getenv("GOAST_BIN"); env != "" {
		candidates = append(candidates, env)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates,
			filepath.Join(home, "legend", "wayside", ".tools", "bin", "goast"),
			filepath.Join(home, "legend", "legend", ".tools", "bin", "goast"),
		)
	}
	for _, dir := range []string{os.TempDir(), "/tmp"} {
		candidates = append(candidates, filepath.Join(dir, "legend-goast-882a0a9c5f15391d8ed41bdb9fe2b9b861808a52", "goast"))
	}
	if lp, err := exec.LookPath("goast"); err == nil {
		candidates = append(candidates, lp)
	}
	for _, cand := range candidates {
		info, err := os.Stat(cand)
		if err != nil || info.IsDir() {
			continue
		}
		out, err := exec.Command(cand, "version").CombinedOutput()
		if err == nil && strings.Contains(string(out), goastVersionPin) {
			return cand
		}
	}
	return ""
}
