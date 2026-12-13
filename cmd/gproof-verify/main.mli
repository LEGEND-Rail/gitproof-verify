type io_writer = external "io.Writer"
type git_runner = external "github.com/legendrail/gitproof-verify/pkg/gitenv.GitRunner"

val version : unit -> string ref
val git_commit : unit -> string ref
val run : string slice -> io_writer -> io_writer -> git_runner -> go_int
val __main : unit -> unit
