type context_t = external "context.Context"
type time_t = external "time.Time"
type io_writer = external "io.Writer"
type os_file = external "os.File"
type flag_set = external "flag.FlagSet"
type flag_err_handling = external "flag.ErrorHandling"
type ed25519_public_key = external "crypto/ed25519.PublicKey"
type attestation_record = external "github.com/legendrail/gitproof-verify/pkg/attestation.AttestationRecord"
type git_runner = external "github.com/legendrail/gitproof-verify/pkg/gitenv.GitRunner"

type check_result = external "github.com/legendrail/gitproof-verify/pkg/verifier.CheckResult" {
  name : string;
  passed : bool;
  message : string
}

type verification_report = external "github.com/legendrail/gitproof-verify/pkg/verifier.VerificationReport" {
  overall_valid : bool;
  commit_hash : string;
  author : string;
  timestamp : time_t;
  checks : check_result slice
}

type verifier_t = external "github.com/legendrail/gitproof-verify/pkg/verifier.Verifier" {
  skip_t_s_a_check : bool
}

external gv_new_flag_set : string -> flag_err_handling -> flag_set ptr = "flag.NewFlagSet" [@@inline]
external gv_continue_on_error : unit -> flag_err_handling = "$var:flag.ContinueOnError"
external gv_fs_set_output : flag_set ptr -> io_writer -> unit = ".SetOutput" [@@inline]
external gv_fs_string_var : flag_set ptr -> string ptr -> string -> string -> string -> unit = ".StringVar" [@@inline]
external gv_fs_bool_var : flag_set ptr -> bool ptr -> string -> bool -> string -> unit = ".BoolVar" [@@inline]
external gv_fs_parse : flag_set ptr -> string slice -> error = ".Parse" [@@inline]
external gv_fs_usage : flag_set ptr -> unit = ".Usage"
external gv_fprintf : io_writer -> string -> any list... -> (go_int * error) = "fmt.Fprintf"
external gv_filepath_join : string list... -> string = "path/filepath.Join" [@@inline]
external gv_read_file : string -> (byte slice * error) = "os.ReadFile" [@@inline]
external gv_json_unmarshal : byte slice -> attestation_record ptr -> error = "encoding/json.Unmarshal" [@@inline]
external gv_hex_decode : string -> (byte slice * error) = "encoding/hex.DecodeString" [@@inline]
external gv_bytes_to_pubkey : byte slice -> ed25519_public_key = "crypto/ed25519.PublicKey"
external gv_bytes_to_str : byte slice -> string = "string"
external gv_trim_space : string -> string = "strings.TrimSpace" [@@inline]
external gv_pub_key_size : unit -> go_int = "$var:crypto/ed25519.PublicKeySize"
external gv_verifier_new : git_runner -> verifier_t ptr = "github.com/legendrail/gitproof-verify/pkg/verifier.New" [@@inline]
external gv_verify_offline : verifier_t ptr -> context_t -> string -> attestation_record ptr -> ed25519_public_key -> (verification_report ptr * error) = ".VerifyOffline" [@@inline]
external gv_ctx_background : unit -> context_t = "context.Background" [@@inline]
external gv_time_format : time_t -> string -> string = ".Format" [@@inline]
external gv_os_args : unit -> string slice = "$var:os.Args"
external gv_os_stdout : unit -> os_file ptr = "$var:os.Stdout"
external gv_os_stderr : unit -> os_file ptr = "$var:os.Stderr"
external gv_writer_of_file : os_file ptr -> io_writer = "$const"
external gv_nil_runner : unit -> git_runner = "$var:nil"
external gv_os_exit : go_int -> unit = "os.Exit" [@@inline]

let version : string ref = ref "v0.1.0"
and git_commit : string ref = ref "HEAD"

(** Run executes the verification CLI. *)
let run (args : string slice) (stdout : io_writer) (stderr : io_writer) (runner : git_runner) : go_int =
  let fs = gv_new_flag_set "gproof-verify" (gv_continue_on_error ()) in
  gv_fs_set_output fs stderr;
  let repo_dir : string = "." in
  let proof_path : string = "" in
  let pub_key_hex : string = "" in
  let skip_t_s_a : bool = false in
  let show_help : bool = false in
  let show_ver : bool = false in
  gv_fs_string_var fs (addr repo_dir) "dir" "." "Path to git repository root";
  gv_fs_string_var fs (addr proof_path) "proof" "" "Path to proof.json (defaults to <dir>/.gitproof/proof.json)";
  gv_fs_string_var fs (addr pub_key_hex) "key" "" "Author Ed25519 public key in hex (defaults to key in proof.json)";
  gv_fs_bool_var fs (addr skip_t_s_a) "skip-tsa" false "Skip RFC 3161 timestamp authority check";
  gv_fs_bool_var fs (addr show_help) "help" false "Show help message";
  gv_fs_bool_var fs (addr show_ver) "version" false "Show verifier version";
  let perr = gv_fs_parse fs args in
  if perr <> no_error then
    return (go_int_of_int 1);
  if show_ver then (
    let (_, _) = gv_fprintf stdout "gproof-verify %s (%s)\n" [!version; !git_commit] in
    return (go_int_of_int 0)
  );
  if show_help then (
    gv_fs_usage fs;
    return (go_int_of_int 0)
  );
  let resolved_proof =
    if proof_path = "" then
      gv_filepath_join [repo_dir; ".gitproof"; "proof.json"]
    else
      proof_path
  in
  let (data, rerr) = gv_read_file resolved_proof in
  if rerr <> no_error then (
    let (_, _) = gv_fprintf stderr "❌ Error reading proof file: %v\n" [rerr] in
    return (go_int_of_int 1)
  );
  let record : attestation_record = zero_val () in
  let uerr = gv_json_unmarshal data (addr record) in
  if uerr <> no_error then (
    let (_, _) = gv_fprintf stderr "❌ Error parsing proof.json: %v\n" [uerr] in
    return (go_int_of_int 1)
  );
  let pub_key = ref (zero_val () : ed25519_public_key) in
  if pub_key_hex <> "" then (
    let (pub_key_bytes, herr) = gv_hex_decode pub_key_hex in
    if herr <> no_error then (
      let (_, _) = gv_fprintf stderr "❌ Invalid hex public key: %v\n" [herr] in
      return (go_int_of_int 1)
    );
    pub_key := gv_bytes_to_pubkey pub_key_bytes
  ) else (
    let key_path = gv_filepath_join [repo_dir; ".gitproof"; "key.pub"] in
    let (key_data, kerr) = gv_read_file key_path in
    if kerr = no_error then (
      let (pub_key_bytes, herr) = gv_hex_decode (gv_trim_space (gv_bytes_to_str key_data)) in
      if herr = no_error && Slice.length pub_key_bytes = gv_pub_key_size () then
        pub_key := gv_bytes_to_pubkey pub_key_bytes
    )
  );
  let v = gv_verifier_new runner in
  v.skip_t_s_a_check <- skip_t_s_a;
  let (report, verr) = gv_verify_offline v (gv_ctx_background ()) repo_dir (addr record) !pub_key in
  if verr <> no_error && is_nil report then (
    let (_, _) = gv_fprintf stderr "❌ Verification failed: %v\n" [verr] in
    return (go_int_of_int 1)
  );
  let (_, _) = gv_fprintf stdout "🔍 GitProof Independent Verifier\n" [] in
  let (_, _) = gv_fprintf stdout "Commit:    %s\n" [report.commit_hash] in
  let (_, _) = gv_fprintf stdout "Author:    %s\n" [report.author] in
  let (_, _) = gv_fprintf stdout "Timestamp: %s\n\n" [gv_time_format report.timestamp "2006-01-02 15:04:05 MST"] in
  for i = 0 to Slice.length report.checks - 1 do
    let check = report.checks.(i) in
    if check.passed then (
      let (_, _) = gv_fprintf stdout "  ✅ %-30s [PASS] %s\n" [check.name; check.message] in
      ()
    ) else (
      let (_, _) = gv_fprintf stdout "  ❌ %-30s [FAIL] %s\n" [check.name; check.message] in
      ()
    )
  done;
  if not report.overall_valid then (
    let (_, _) = gv_fprintf stderr "\n❌ VERIFICATION FAILED: Record does not mathematically authenticate repository state.\n" [] in
    return (go_int_of_int 1)
  );
  let (_, _) = gv_fprintf stdout "\n🛡️ VERIFICATION SUCCESSFUL: Provenance and RFC 3161 timestamp mathematically authenticated.\n" [] in
  go_int_of_int 0

let __main () : unit =
  let all = gv_os_args () in
  let rest = ref (Slice.make 0 : string slice) in
  for i = 1 to Slice.length all - 1 do
    rest := Slice.append !rest all.(i)
  done;
  let exit_code = run !rest (gv_writer_of_file (gv_os_stdout ())) (gv_writer_of_file (gv_os_stderr ())) (gv_nil_runner ()) in
  gv_os_exit exit_code
