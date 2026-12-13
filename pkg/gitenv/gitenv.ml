type context_t = external "context.Context"
type time_t = external "time.Time"
type bytes_buffer = external "bytes.Buffer"
type io_writer = external "io.Writer"

type exec_cmd = external "os/exec.Cmd" {
  dir : string;
  stdout : io_writer;
  stderr : io_writer
}

(** RepositoryState captures the cryptographic and author metadata of a Git repository at HEAD. *)
type repository_state = {
  repo_root : string;
  branch : string;
  commit_hash : string;
  tree_hash : string;
  parent_hashes : string slice;
  author_name : string;
  author_email : string;
  author_date : time_t;
  committer_name : string;
  committer_email : string;
  committer_date : time_t;
  is_clean : bool
}

(** GitRunner abstracts command execution for testability. *)
type git_runner = external "interface{ RunGit(ctx context.Context, dir string, args ...string) (string, error) }"

(** ExecRunner executes real git commands using os/exec. *)
type exec_runner = {}

external ge_errors_new : string -> error = "errors.New" [@@inline]
external ge_errorf : string -> any list... -> error = "fmt.Errorf"
external ge_sprintf : string -> any list... -> string = "fmt.Sprintf"
external ge_command_ctx : context_t -> string -> string list... -> exec_cmd ptr = "os/exec.CommandContext" [@@inline]
external ge_buf_writer : bytes_buffer ptr -> io_writer = "io.Writer"
external ge_buf_string : bytes_buffer ptr -> string = ".String" [@@inline]
external ge_cmd_run : exec_cmd ptr -> error = ".Run" [@@inline]
external ge_strings_join : string slice -> string -> string = "strings.Join" [@@inline]
external ge_trim_space : string -> string = "strings.TrimSpace" [@@inline]
external ge_fields : string -> string slice = "strings.Fields" [@@inline]
external ge_split : string -> string -> string slice = "strings.Split" [@@inline]
external ge_parse_int : string -> go_int -> go_int -> (int * error) = "strconv.ParseInt" [@@inline]
external ge_time_unix : int -> int -> time_t = "time.Unix" [@@inline]
external ge_time_utc : time_t -> time_t = ".UTC" [@@inline]
external ge_exec_as_runner : exec_runner -> git_runner = "GitRunner"
external ge_run_git : git_runner -> context_t -> string -> string list... -> (string * error) = ".RunGit" [@@inline]

let err_not_git_repository : error = ge_errors_new "gitenv: not a git repository"
let err_dirty_working_tree : error = ge_errors_new "gitenv: working tree contains uncommitted changes"
let err_detached_head : error = ge_errors_new "gitenv: repository is in detached HEAD state"

let (e : exec_runner) exec_runner__m__run_git (ctx : context_t) (dir : string) (args : string list...) : (string * error) =
  let cmd = ge_command_ctx ctx "git" args... in
  if dir <> "" then
    cmd.dir <- dir;
  let stdout : bytes_buffer = zero_val () in
  let stderr : bytes_buffer = zero_val () in
  cmd.stdout <- ge_buf_writer (addr stdout);
  cmd.stderr <- ge_buf_writer (addr stderr);
  let err = ge_cmd_run cmd in
  if err <> no_error then
    return ("", ge_errorf "git %s failed: %w: %s" [ge_strings_join (args :> string slice) " "; err; ge_trim_space (ge_buf_string (addr stderr))]);
  (ge_trim_space (ge_buf_string (addr stdout)), no_error)

(** Inspect reads and validates repository state for the current working directory. *)
let inspect (ctx : context_t) (runner_in : git_runner) (dir : string) : (repository_state ptr * error) =
  let runner =
    if is_nil runner_in then
      let er : exec_runner = zero_val () in
      ge_exec_as_runner er
    else
      runner_in
  in
  let (root, rerr) = ge_run_git runner ctx dir ["rev-parse"; "--show-toplevel"] in
  if rerr <> no_error then
    return (Null, err_not_git_repository);
  let (status_output, serr) = ge_run_git runner ctx root ["status"; "--porcelain"] in
  if serr <> no_error then
    return (Null, ge_errorf "gitenv: status check failed: %w" [serr]);
  let is_clean = ge_trim_space status_output = "" in
  let (branch, _) = ge_run_git runner ctx root ["rev-parse"; "--abbrev-ref"; "HEAD"] in
  let (commit_hash, cerr) = ge_run_git runner ctx root ["rev-parse"; "HEAD"] in
  if cerr <> no_error then
    return (Null, ge_errorf "gitenv: failed to resolve HEAD: %w" [cerr]);
  let (tree_hash, terr) = ge_run_git runner ctx root ["rev-parse"; "HEAD^{tree}"] in
  if terr <> no_error then
    return (Null, ge_errorf "gitenv: failed to resolve tree hash: %w" [terr]);
  let (parents_raw, _) = ge_run_git runner ctx root ["log"; "-1"; "--format=%P"; commit_hash] in
  let parent_hashes : string slice =
    if ge_trim_space parents_raw <> "" then
      ge_fields parents_raw
    else
      zero_val ()
  in
  let format = "%an%x00%ae%x00%at%x00%cn%x00%ce%x00%ct" in
  let (meta_raw, merr) = ge_run_git runner ctx root ["log"; "-1"; ge_sprintf "--format=%s" [format]; commit_hash] in
  if merr <> no_error then
    return (Null, ge_errorf "gitenv: failed to read commit metadata: %w" [merr]);
  let parts = ge_split meta_raw "\x00" in
  if Slice.length parts < 6 then
    return (Null, ge_errorf "gitenv: invalid commit metadata format" []);
  let (author_unix, _) = ge_parse_int parts.(2) (go_int_of_int 10) (go_int_of_int 64) in
  let (committer_unix, _) = ge_parse_int parts.(5) (go_int_of_int 10) (go_int_of_int 64) in
  (addr {
    repo_root = root;
    branch = branch;
    commit_hash = commit_hash;
    tree_hash = tree_hash;
    parent_hashes = parent_hashes;
    author_name = parts.(0);
    author_email = parts.(1);
    author_date = ge_time_utc (ge_time_unix author_unix 0);
    committer_name = parts.(3);
    committer_email = parts.(4);
    committer_date = ge_time_utc (ge_time_unix committer_unix 0);
    is_clean = is_clean
  }, no_error)
