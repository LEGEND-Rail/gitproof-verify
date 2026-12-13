package gitenv

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// RepositoryState captures the cryptographic and author metadata of a Git repository at HEAD.
type RepositoryState struct {
	RepoRoot       string
	Branch         string
	CommitHash     string
	TreeHash       string
	ParentHashes   []string
	AuthorName     string
	AuthorEmail    string
	AuthorDate     time.Time
	CommitterName  string
	CommitterEmail string
	CommitterDate  time.Time
	IsClean        bool
}

// GitRunner abstracts command execution for testability.
type GitRunner interface {
	RunGit(ctx context.Context, dir string, args ...string) (string, error)
}

// ExecRunner executes real git commands using os/exec.
type ExecRunner struct {
}

func geBufWriter(arg0 *bytes.Buffer) io.Writer {
	return io.Writer(arg0)
}
func geExecAsRunner(arg0 ExecRunner) GitRunner {
	return GitRunner(arg0)
}

var ErrNotGitRepository error = errors.New("gitenv: not a git repository")
var ErrDirtyWorkingTree error = errors.New("gitenv: working tree contains uncommitted changes")
var ErrDetachedHead error = errors.New("gitenv: repository is in detached HEAD state")

func (e ExecRunner) RunGit(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	_ = cmd
	if dir != "" {
		cmd.Dir = dir
	}
	stdout := bytes.Buffer{}
	_ = stdout
	stderr := bytes.Buffer{}
	_ = stderr
	cmd.Stdout = geBufWriter(&stdout)
	cmd.Stderr = geBufWriter(&stderr)
	err := cmd.Run()
	_ = err
	if err != nil {
		return "", fmt.Errorf("git %s failed: %w: %s", strings.Join(args, " "), err, strings.TrimSpace((&stderr).String()))
	}
	return strings.TrimSpace((&stdout).String()), nil
}

// Inspect reads and validates repository state for the current working directory.
func Inspect(ctx context.Context, runnerIn GitRunner, dir string) (*RepositoryState, error) {
	runner := func() GitRunner {
		if runnerIn == nil {
			er := ExecRunner{}
			_ = er
			return geExecAsRunner(er)
		}
		return runnerIn
	}()
	_ = runner
	root, rerr := runner.RunGit(ctx, dir, "rev-parse", "--show-toplevel")
	_ = root
	_ = rerr
	if rerr != nil {
		return nil, ErrNotGitRepository
	}
	statusOutput, serr := runner.RunGit(ctx, root, "status", "--porcelain")
	_ = statusOutput
	_ = serr
	if serr != nil {
		return nil, fmt.Errorf("gitenv: status check failed: %w", serr)
	}
	isClean := strings.TrimSpace(statusOutput) == ""
	_ = isClean
	branch, _ := runner.RunGit(ctx, root, "rev-parse", "--abbrev-ref", "HEAD")
	_ = branch
	commitHash, cerr := runner.RunGit(ctx, root, "rev-parse", "HEAD")
	_ = commitHash
	_ = cerr
	if cerr != nil {
		return nil, fmt.Errorf("gitenv: failed to resolve HEAD: %w", cerr)
	}
	treeHash, terr := runner.RunGit(ctx, root, "rev-parse", "HEAD^{tree}")
	_ = treeHash
	_ = terr
	if terr != nil {
		return nil, fmt.Errorf("gitenv: failed to resolve tree hash: %w", terr)
	}
	parentsRaw, _ := runner.RunGit(ctx, root, "log", "-1", "--format=%P", commitHash)
	_ = parentsRaw
	parentHashes := func() []string {
		if strings.TrimSpace(parentsRaw) != "" {
			return strings.Fields(parentsRaw)
		}
		return nil
	}()
	_ = parentHashes
	format := "%an%x00%ae%x00%at%x00%cn%x00%ce%x00%ct"
	_ = format
	metaRaw, merr := runner.RunGit(ctx, root, "log", "-1", fmt.Sprintf("--format=%s", format), commitHash)
	_ = metaRaw
	_ = merr
	if merr != nil {
		return nil, fmt.Errorf("gitenv: failed to read commit metadata: %w", merr)
	}
	parts := strings.Split(metaRaw, "\x00")
	_ = parts
	if len(parts) < 6 {
		return nil, fmt.Errorf("gitenv: invalid commit metadata format")
	}
	authorUnix, _ := strconv.ParseInt(parts[2], int(10), int(64))
	_ = authorUnix
	committerUnix, _ := strconv.ParseInt(parts[5], int(10), int(64))
	_ = committerUnix
	return &RepositoryState{RepoRoot: root, Branch: branch, CommitHash: commitHash, TreeHash: treeHash, ParentHashes: parentHashes, AuthorName: parts[0], AuthorEmail: parts[1], AuthorDate: time.Unix(authorUnix, 0).UTC(), CommitterName: parts[3], CommitterEmail: parts[4], CommitterDate: time.Unix(committerUnix, 0).UTC(), IsClean: isClean}, nil
}
