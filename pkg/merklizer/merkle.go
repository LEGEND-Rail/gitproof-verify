package merklizer

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
)

func mkB32Slice(arg0 [32]byte) []byte {
	return arg0[:]
}

// RFC 6962 Domain Separation Prefixes
const LeafPrefix byte = 0
const NodePrefix byte = 1

var ErrEmptyLeaves error = errors.New("merklizer: cannot compute root of empty leaf set")
var ErrIndexBounds error = errors.New("merklizer: leaf index out of bounds")
var ErrInvalidProof error = errors.New("merklizer: invalid proof")

// HashNode computes sha256 of 0x01 || left || right following RFC 6962.
func HashNode(left [32]byte, right [32]byte) [32]byte {
	buf := bytes.Buffer{}
	_ = buf
	_ = (&buf).WriteByte(NodePrefix)
	_, _ = (&buf).Write(mkB32Slice(left))
	_, _ = (&buf).Write(mkB32Slice(right))
	return sha256.Sum256((&buf).Bytes())
}

// HashLeaf computes sha256 of 0x00 || data following RFC 6962.
func HashLeaf(data []byte) [32]byte {
	buf := bytes.Buffer{}
	_ = buf
	_ = (&buf).WriteByte(LeafPrefix)
	_, _ = (&buf).Write(data)
	return sha256.Sum256((&buf).Bytes())
}

// ComputeRoot builds a Merkle tree from leaves and returns the root hash.
// Odd node at a level is PROMOTED unchanged (never duplicated), closing CVE-2012-2459.
func ComputeRoot(leaves [][32]byte) ([32]byte, error) {
	n := int64(len(leaves))
	_ = n
	if n == 0 {
		return [32]byte{}, ErrEmptyLeaves
	}
	if n == 1 {
		return leaves[0], nil
	}
	current := make([][32]byte, 0)
	_ = current
	for i := int64(0); i < n; i++ {
		current = append(current, leaves[i])
	}
	for int64(len(current)) > 1 {
		cur := current
		_ = cur
		curLen := int64(len(cur))
		_ = curLen
		next := make([][32]byte, 0)
		_ = next
		var i int64 = 0
		_ = i
		for i < curLen {
			if i+1 == curLen {
				next = append(next, cur[i])
			} else {
				next = append(next, HashNode(cur[i], cur[i+1]))
			}
			i += 2
		}
		current = next
	}
	return current[0], nil
}

// GenerateProof computes the Merkle audit path for the leaf at index.
func GenerateProof(leaves [][32]byte, index int) ([][32]byte, error) {
	n := int64(len(leaves))
	_ = n
	if n == 0 {
		return nil, ErrEmptyLeaves
	}
	idx0 := int64(index)
	_ = idx0
	if idx0 < 0 || idx0 >= n {
		return nil, ErrIndexBounds
	}
	if n == 1 {
		return nil, nil
	}
	proof := make([][32]byte, 0)
	_ = proof
	current := make([][32]byte, 0)
	_ = current
	for i := int64(0); i < n; i++ {
		current = append(current, leaves[i])
	}
	idx := idx0
	_ = idx
	for int64(len(current)) > 1 {
		cur := current
		_ = cur
		curLen := int64(len(cur))
		_ = curLen
		next := make([][32]byte, 0)
		_ = next
		var i int64 = 0
		_ = i
		for i < curLen {
			if i+1 == curLen {
				if i == idx {
					idx = int64(len(next))
				}
				next = append(next, cur[i])
			} else {
				if i == idx {
					proof = append(proof, cur[i+1])
					idx = int64(len(next))
				} else if i+1 == idx {
					proof = append(proof, cur[i])
					idx = int64(len(next))
				}
				next = append(next, HashNode(cur[i], cur[i+1]))
			}
			i += 2
		}
		current = next
	}
	return proof, nil
}

// VerifyProof verifies that leaf belongs to root at given index using proof path.
func VerifyProof(leaf [32]byte, proof [][32]byte, index int, root [32]byte, totalLeaves int) bool {
	total := int64(totalLeaves)
	_ = total
	idx0 := int64(index)
	_ = idx0
	proofLen := int64(len(proof))
	_ = proofLen
	if total <= 0 || idx0 < 0 || idx0 >= total {
		return false
	}
	if total == 1 {
		return leaf == root && proofLen == 0
	}
	current := leaf
	_ = current
	idx := idx0
	_ = idx
	levelSize := total
	_ = levelSize
	var proofIdx int64 = 0
	_ = proofIdx
	for levelSize > 1 {
		isOdd := levelSize%2 == 1
		_ = isOdd
		isLast := idx == levelSize-1
		_ = isLast
		if isOdd && isLast {
			idx /= 2
		} else {
			if proofIdx >= proofLen {
				return false
			}
			sibling := proof[proofIdx]
			_ = sibling
			proofIdx++
			if idx%2 == 0 {
				current = HashNode(current, sibling)
			} else {
				current = HashNode(sibling, current)
			}
			idx /= 2
		}
		levelSize = (levelSize + 1) / 2
	}
	if proofIdx != proofLen {
		return false
	}
	return current == root
}

// Bytes32ToHex returns standard 64-character lowercase hex encoding.
func Bytes32ToHex(b [32]byte) string {
	return fmt.Sprintf("%x", mkB32Slice(b))
}
