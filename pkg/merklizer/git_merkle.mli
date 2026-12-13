type context_t = external "context.Context"
type git_runner = external "github.com/legendrail/gitproof-verify/pkg/gitenv.GitRunner"

type git_file_leaf = {
  mode: string;
  type_: string;
  object_: string;
  path: string;
  leaf_hash: bytes32;
}

type tree_provenance = {
  commit_hash: string;
  tree_hash: string;
  leaves: git_file_leaf slice;
  tree_merkle_root: bytes32;
  overall_merkle_root: bytes32;
}

val domain_git_leaf : unit -> string
val domain_root : unit -> string
val compute_git_file_leaf : string -> string -> string -> string -> git_file_leaf
val compute_tree_provenance : context_t -> git_runner -> string -> string -> (tree_provenance ptr * error)
