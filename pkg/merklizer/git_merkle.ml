type context_t = external "context.Context"
type bytes_buffer = external "bytes.Buffer"
type git_runner = external "github.com/legendrail/gitproof-verify/pkg/gitenv.GitRunner"
type exec_runner = external "github.com/legendrail/gitproof-verify/pkg/gitenv.ExecRunner" {}

(** GitFileLeaf represents a single file's cryptographic commitment in the tree. *)
type git_file_leaf = {
  mode : string;
  type_ : string;
  object_ : string;
  path : string;
  leaf_hash : bytes32
}

(** TreeProvenance contains the deterministic Merkle root and leaves computed over a Git commit tree. *)
type tree_provenance = {
  commit_hash : string;
  tree_hash : string;
  leaves : git_file_leaf slice;
  tree_merkle_root : bytes32;
  overall_merkle_root : bytes32
}

external gm_byte : int -> byte = "$const"
external gm_errorf : string -> any list... -> error = "fmt.Errorf"
external gm_sprintf : string -> any list... -> string = "fmt.Sprintf"
external gm_sha256_sum : byte slice -> bytes32 = "crypto/sha256.Sum256" [@@inline]
external gm_b32_slice : bytes32 -> byte slice = "$slice"
external gm_str_bytes : string -> byte slice = "[]byte"
external gm_buf_write_string : bytes_buffer ptr -> string -> (go_int * error) = ".WriteString" [@@inline]
external gm_buf_write_byte : bytes_buffer ptr -> byte -> error = ".WriteByte" [@@inline]
external gm_buf_write : bytes_buffer ptr -> byte slice -> (go_int * error) = ".Write" [@@inline]
external gm_buf_bytes : bytes_buffer ptr -> byte slice = ".Bytes" [@@inline]
external gm_trim_space : string -> string = "strings.TrimSpace" [@@inline]
external gm_split : string -> string -> string slice = "strings.Split" [@@inline]
external gm_split_n : string -> string -> go_int -> string slice = "strings.SplitN" [@@inline]
external gm_fields : string -> string slice = "strings.Fields" [@@inline]
external gm_sort_slice : git_file_leaf slice -> (go_int -> go_int -> bool) -> unit = "sort.Slice" [@@inline]
external gm_exec_as_runner : exec_runner -> git_runner = "github.com/legendrail/gitproof-verify/pkg/gitenv.GitRunner"
external gm_run_git : git_runner -> context_t -> string -> string list... -> (string * error) = ".RunGit" [@@inline]
external gm_hash_leaf : byte slice -> bytes32 = "HashLeaf" [@@inline]
external gm_compute_root : bytes32 slice -> (bytes32 * error) = "ComputeRoot" [@@inline]

let domain_git_leaf = "gitproof.leaf.v1"
let domain_root = "gitproof.root.v1"

(** ComputeGitFileLeaf computes a deterministic RFC 6962 leaf hash for a repository file. *)
let compute_git_file_leaf (mode : string) (object_type : string) (object_hash : string) (path : string) : git_file_leaf =
  let buf : bytes_buffer = zero_val () in
  let nul = gm_byte 0 in
  let (_, _) = gm_buf_write_string (addr buf) domain_git_leaf in
  let _ = gm_buf_write_byte (addr buf) nul in
  let (_, _) = gm_buf_write_string (addr buf) mode in
  let _ = gm_buf_write_byte (addr buf) nul in
  let (_, _) = gm_buf_write_string (addr buf) object_type in
  let _ = gm_buf_write_byte (addr buf) nul in
  let (_, _) = gm_buf_write_string (addr buf) object_hash in
  let _ = gm_buf_write_byte (addr buf) nul in
  let (_, _) = gm_buf_write_string (addr buf) path in
  let inner = gm_sha256_sum (gm_buf_bytes (addr buf)) in
  let leaf_hash = gm_hash_leaf (gm_b32_slice inner) in
  {
    mode = mode;
    type_ = object_type;
    object_ = object_hash;
    path = path;
    leaf_hash = leaf_hash
  }

(** ComputeTreeProvenance traverses the Git tree at commitHash and computes the bit-for-bit Merkle root. *)
let compute_tree_provenance (ctx : context_t) (runner_in : git_runner) (repo_root : string) (commit_hash : string) : (tree_provenance ptr * error) =
  let runner =
    if is_nil runner_in then
      let er : exec_runner = zero_val () in
      gm_exec_as_runner er
    else
      runner_in
  in
  let (actual_commit, cerr) = gm_run_git runner ctx repo_root ["rev-parse"; commit_hash] in
  if cerr <> no_error then
    return (Null, gm_errorf "merklizer: failed to resolve commit %s: %w" [commit_hash; cerr]);
  let (tree_hash, terr) = gm_run_git runner ctx repo_root ["rev-parse"; gm_sprintf "%s^{tree}" [actual_commit]] in
  if terr <> no_error then
    return (Null, gm_errorf "merklizer: failed to resolve tree for %s: %w" [actual_commit; terr]);
  let (ls_output, lerr) = gm_run_git runner ctx repo_root ["ls-tree"; "-r"; "-z"; tree_hash] in
  if lerr <> no_error then
    return (Null, gm_errorf "merklizer: ls-tree failed: %w" [lerr]);
  let leaves = ref (Slice.make 0 : git_file_leaf slice) in
  if ls_output <> "" then (
    let records = gm_split ls_output "\x00" in
    for i = 0 to Slice.length records - 1 do
      let rec_str = records.(i) in
      if gm_trim_space rec_str <> "" then (
        let tab_parts = gm_split_n rec_str "\t" (go_int_of_int 2) in
        if Slice.length tab_parts = 2 then (
          let path = tab_parts.(1) in
          let meta_parts = gm_fields tab_parts.(0) in
          if Slice.length meta_parts >= 3 then (
            let leaf = compute_git_file_leaf meta_parts.(0) meta_parts.(1) meta_parts.(2) path in
            leaves := Slice.append !leaves leaf
          )
        )
      )
    done
  );
  let sorted_leaves = !leaves in
  gm_sort_slice sorted_leaves (fun (i : go_int) (j : go_int) ->
    sorted_leaves.(int_of_go_int i).path < sorted_leaves.(int_of_go_int j).path
  );
  let leaf_hashes = ref (Slice.make 0 : bytes32 slice) in
  for i = 0 to Slice.length sorted_leaves - 1 do
    leaf_hashes := Slice.append !leaf_hashes sorted_leaves.(i).leaf_hash
  done;
  let tree_merkle_root = ref (zero_val () : bytes32) in
  if Slice.length !leaf_hashes = 0 then
    tree_merkle_root := gm_sha256_sum (gm_str_bytes "gitproof.empty.tree.v1")
  else (
    let (root, rerr) = gm_compute_root !leaf_hashes in
    if rerr <> no_error then
      return (Null, gm_errorf "merklizer: failed to compute root: %w" [rerr]);
    tree_merkle_root := root
  );
  let log_format = "%an%x00%ae%x00%at%x00%cn%x00%ce%x00%ct%x00%P" in
  let (meta_raw, merr) = gm_run_git runner ctx repo_root ["log"; "-1"; gm_sprintf "--format=%s" [log_format]; actual_commit] in
  if merr <> no_error then
    return (Null, gm_errorf "merklizer: failed to read commit log for %s: %w" [actual_commit; merr]);
  let overall_buf : bytes_buffer = zero_val () in
  let nul = gm_byte 0 in
  let (_, _) = gm_buf_write_string (addr overall_buf) domain_root in
  let _ = gm_buf_write_byte (addr overall_buf) nul in
  let (_, _) = gm_buf_write (addr overall_buf) (gm_b32_slice !tree_merkle_root) in
  let _ = gm_buf_write_byte (addr overall_buf) nul in
  let (_, _) = gm_buf_write_string (addr overall_buf) meta_raw in
  let overall_root = gm_sha256_sum (gm_buf_bytes (addr overall_buf)) in
  (addr {
    commit_hash = actual_commit;
    tree_hash = tree_hash;
    leaves = sorted_leaves;
    tree_merkle_root = !tree_merkle_root;
    overall_merkle_root = overall_root
  }, no_error)
