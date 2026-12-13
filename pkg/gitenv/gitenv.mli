type context_t = external "context.Context"
type time_t = external "time.Time"

type repository_state = {
  repo_root: string;
  branch: string;
  commit_hash: string;
  tree_hash: string;
  parent_hashes: string slice;
  author_name: string;
  author_email: string;
  author_date: time_t;
  committer_name: string;
  committer_email: string;
  committer_date: time_t;
  is_clean: bool;
}

type git_runner = external "interface{ RunGit(ctx context.Context, dir string, args ...string) (string, error) }"

type exec_runner = {}

val err_not_git_repository : unit -> error
val err_dirty_working_tree : unit -> error
val err_detached_head : unit -> error
val (e : exec_runner) exec_runner__m__run_git : context_t -> string -> string list... -> (string * error)
val inspect : context_t -> git_runner -> string -> (repository_state ptr * error)
