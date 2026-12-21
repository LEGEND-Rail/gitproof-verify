package merklizer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"github.com/legendrail/gitproof-verify/pkg/gitenv"
	"sort"
	"strings"
)

// GitFileLeaf represents a single file's cryptographic commitment in the tree.
type GitFileLeaf struct {
	Mode     string
	Type     string
	Object   string
	Path     string
	LeafHash [32]byte
}

// TreeProvenance contains the deterministic Merkle root and leaves computed over a Git commit tree.
type TreeProvenance struct {
	CommitHash        string
	TreeHash          string
	Leaves            []GitFileLeaf
	TreeMerkleRoot    [32]byte
	OverallMerkleRoot [32]byte
}

func gmB32Slice(arg0 [32]byte) []byte {
	return arg0[:]
}
func gmStrBytes(arg0 string) []byte {
	return []byte(arg0)
}
func gmExecAsRunner(arg0 gitenv.ExecRunner) gitenv.GitRunner {
	return gitenv.GitRunner(arg0)
}

const DomainGitLeaf = "gitproof.leaf.v1"
const DomainRoot = "gitproof.root.v1"

// ComputeGitFileLeaf computes a deterministic RFC 6962 leaf hash for a repository file.
func ComputeGitFileLeaf(mode string, objectType string, objectHash string, path string) GitFileLeaf {
	buf := bytes.Buffer{}
	_ = buf
	nul := byte(0)
	_ = nul
	_, _ = (&buf).WriteString(DomainGitLeaf)
	_ = (&buf).WriteByte(nul)
	_, _ = (&buf).WriteString(mode)
	_ = (&buf).WriteByte(nul)
	_, _ = (&buf).WriteString(objectType)
	_ = (&buf).WriteByte(nul)
	_, _ = (&buf).WriteString(objectHash)
	_ = (&buf).WriteByte(nul)
	_, _ = (&buf).WriteString(path)
	inner := sha256.Sum256((&buf).Bytes())
	_ = inner
	leafHash := HashLeaf(gmB32Slice(inner))
	_ = leafHash
	return GitFileLeaf{Mode: mode, Type: objectType, Object: objectHash, Path: path, LeafHash: leafHash}
}

// ComputeTreeProvenance traverses the Git tree at commitHash and computes the bit-for-bit Merkle root.
func ComputeTreeProvenance(ctx context.Context, runnerIn gitenv.GitRunner, repoRoot string, commitHash string) (*TreeProvenance, error) {
	runner := func() gitenv.GitRunner {
		if runnerIn == nil {
			er := gitenv.ExecRunner{}
			_ = er
			return gmExecAsRunner(er)
		}
		return runnerIn
	}()
	_ = runner
	actualCommit, cerr := runner.RunGit(ctx, repoRoot, "rev-parse", commitHash)
	_ = actualCommit
	_ = cerr
	if cerr != nil {
		return nil, fmt.Errorf("merklizer: failed to resolve commit %s: %w", commitHash, cerr)
	}
	treeHash, terr := runner.RunGit(ctx, repoRoot, "rev-parse", fmt.Sprintf("%s^{tree}", actualCommit))
	_ = treeHash
	_ = terr
	if terr != nil {
		return nil, fmt.Errorf("merklizer: failed to resolve tree for %s: %w", actualCommit, terr)
	}
	lsOutput, lerr := runner.RunGit(ctx, repoRoot, "ls-tree", "-r", "-z", treeHash)
	_ = lsOutput
	_ = lerr
	if lerr != nil {
		return nil, fmt.Errorf("merklizer: ls-tree failed: %w", lerr)
	}
	leaves := make([]GitFileLeaf, 0)
	_ = leaves
	if lsOutput != "" {
		records := strings.Split(lsOutput, "\x00")
		_ = records
		for i, _hi1 := 0, len(records); i < _hi1; i++ {
			recStr := records[i]
			_ = recStr
			if strings.TrimSpace(recStr) != "" {
				tabParts := strings.SplitN(recStr, "\t", int(2))
				_ = tabParts
				if len(tabParts) == 2 {
					path := tabParts[1]
					_ = path
					metaParts := strings.Fields(tabParts[0])
					_ = metaParts
					if len(metaParts) >= 3 {
						leaf := ComputeGitFileLeaf(metaParts[0], metaParts[1], metaParts[2], path)
						_ = leaf
						leaves = append(leaves, leaf)
					}
				}
			}
		}
	}
	sortedLeaves := leaves
	_ = sortedLeaves
	sort.Slice(sortedLeaves, func(i int, j int) bool {
		return sortedLeaves[int64(i)].Path < sortedLeaves[int64(j)].Path
	})
	leafHashes := make([][32]byte, 0)
	_ = leafHashes
	for i, _hi2 := 0, len(sortedLeaves); i < _hi2; i++ {
		leafHashes = append(leafHashes, sortedLeaves[i].LeafHash)
	}
	treeMerkleRoot := [32]byte{}
	_ = treeMerkleRoot
	if len(leafHashes) == 0 {
		treeMerkleRoot = sha256.Sum256(gmStrBytes("gitproof.empty.tree.v1"))
	} else {
		root, rerr := ComputeRoot(leafHashes)
		_ = root
		_ = rerr
		if rerr != nil {
			return nil, fmt.Errorf("merklizer: failed to compute root: %w", rerr)
		}
		treeMerkleRoot = root
	}
	logFormat := "%an%x00%ae%x00%at%x00%cn%x00%ce%x00%ct%x00%P"
	_ = logFormat
	metaRaw, merr := runner.RunGit(ctx, repoRoot, "log", "-1", fmt.Sprintf("--format=%s", logFormat), actualCommit)
	_ = metaRaw
	_ = merr
	if merr != nil {
		return nil, fmt.Errorf("merklizer: failed to read commit log for %s: %w", actualCommit, merr)
	}
	overallBuf := bytes.Buffer{}
	_ = overallBuf
	nul := byte(0)
	_ = nul
	_, _ = (&overallBuf).WriteString(DomainRoot)
	_ = (&overallBuf).WriteByte(nul)
	_, _ = (&overallBuf).Write(gmB32Slice(treeMerkleRoot))
	_ = (&overallBuf).WriteByte(nul)
	_, _ = (&overallBuf).WriteString(metaRaw)
	overallRoot := sha256.Sum256((&overallBuf).Bytes())
	_ = overallRoot
	return &TreeProvenance{CommitHash: actualCommit, TreeHash: treeHash, Leaves: sortedLeaves, TreeMerkleRoot: treeMerkleRoot, OverallMerkleRoot: overallRoot}, nil
}
