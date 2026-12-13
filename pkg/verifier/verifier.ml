type context_t = external "context.Context"
type time_t = external "time.Time"
type ed25519_public_key = external "crypto/ed25519.PublicKey"
type base64_encoding = external "encoding/base64.Encoding"
type git_runner = external "github.com/legendrail/gitproof-verify/pkg/gitenv.GitRunner"
type exec_runner = external "github.com/legendrail/gitproof-verify/pkg/gitenv.ExecRunner" {}

type repository_info = external "github.com/legendrail/gitproof-verify/pkg/attestation.RepositoryInfo" {
  commit_hash : string;
  tree_merkle_root : string;
  overall_merkle_root : string
}

type authorship_info = external "github.com/legendrail/gitproof-verify/pkg/attestation.AuthorshipInfo" {
  author_name : string;
  authored_timestamp : time_t;
  signing_key_i_d : string
}

type notarization_info = external "github.com/legendrail/gitproof-verify/pkg/attestation.NotarizationInfo" {
  t_s_a_authority : string;
  r_f_c3161_token_base64 : string
}

type attestation_record = external "github.com/legendrail/gitproof-verify/pkg/attestation.AttestationRecord" {
  repository : repository_info;
  authorship : authorship_info;
  notarization : notarization_info
}

type tree_provenance = external "github.com/legendrail/gitproof-verify/pkg/merklizer.TreeProvenance" {
  tree_merkle_root : bytes32;
  overall_merkle_root : bytes32
}

(** CheckResult represents the outcome of an individual verification gate. *)
type check_result = {
  name : string;
  passed : bool;
  message : string
}

(** VerificationReport contains the complete multi-gate audit trail. *)
type verification_report = {
  overall_valid : bool;
  commit_hash : string;
  author : string;
  signing_key_i_d : string;
  timestamp : time_t;
  checks : check_result slice
}

(** Verifier executes offline mathematical proofs over Git repositories and attestation records. *)
type verifier = {
  git_runner : git_runner;
  skip_t_s_a_check : bool
}

external vf_errors_new : string -> error = "errors.New" [@@inline]
external vf_errorf : string -> any list... -> error = "fmt.Errorf"
external vf_sprintf : string -> any list... -> string = "fmt.Sprintf"
external vf_exec_as_runner : exec_runner -> git_runner = "github.com/legendrail/gitproof-verify/pkg/gitenv.GitRunner"
external vf_pub_len : ed25519_public_key -> go_int = "len" [@@inline]
external vf_verify_attestation : attestation_record ptr -> ed25519_public_key -> (bool * error) = "github.com/legendrail/gitproof-verify/pkg/attestation.VerifyAttestation" [@@inline]
external vf_compute_tree_provenance : context_t -> git_runner -> string -> string -> (tree_provenance ptr * error) = "github.com/legendrail/gitproof-verify/pkg/merklizer.ComputeTreeProvenance" [@@inline]
external vf_bytes32_to_hex : bytes32 -> string = "github.com/legendrail/gitproof-verify/pkg/merklizer.Bytes32ToHex" [@@inline]
external vf_b32_slice : bytes32 -> byte slice = "$slice"
external vf_std_encoding : unit -> base64_encoding ptr = "$var:encoding/base64.StdEncoding"
external vf_b64_decode : base64_encoding ptr -> string -> (byte slice * error) = ".DecodeString" [@@inline]
external vf_notarize_verify : byte slice -> byte slice -> (time_t * error) = "github.com/legendrail/gitproof-verify/pkg/notarize.Verify" [@@inline]
external vf_time_format : time_t -> string -> string = ".Format" [@@inline]
external vf_rfc3339 : unit -> string = "$var:time.RFC3339"

let err_merkle_root_mismatch : error = vf_errors_new "verifier: computed Merkle root does not match attestation"
let err_signature_invalid : error = vf_errors_new "verifier: author signature verification failed"
let err_timestamp_invalid : error = vf_errors_new "verifier: timestamp verification failed"
let err_commit_mismatch : error = vf_errors_new "verifier: repository HEAD does not match attestation commit"
let err_missing_attestation : error = vf_errors_new "verifier: attestation record is nil"
let err_missing_public_key : error = vf_errors_new "verifier: missing public key for verification"

(** New returns a Verifier instance. *)
let new_ (runner_in : git_runner) : verifier ptr =
  let runner =
    if is_nil runner_in then
      let er : exec_runner = zero_val () in
      vf_exec_as_runner er
    else
      runner_in
  in
  addr {
    git_runner = runner;
    skip_t_s_a_check = false
  }

(** VerifyOffline validates that the attestation record mathematically matches the local Git repository state. *)
let (v : verifier ptr) verifier__m__verify_offline (ctx : context_t) (repo_root : string) (record : attestation_record ptr) (pub_key : ed25519_public_key) : (verification_report ptr * error) =
  if is_nil record then
    return (Null, err_missing_attestation);
  let report = addr {
    overall_valid = true;
    commit_hash = record.repository.commit_hash;
    author = record.authorship.author_name;
    signing_key_i_d = record.authorship.signing_key_i_d;
    timestamp = record.authorship.authored_timestamp;
    checks = (Slice.make 0 : check_result slice)
  } in
  if vf_pub_len pub_key = go_int_of_int 0 then (
    let sig_check = {
      name = "Author Ed25519 Signature";
      passed = false;
      message = "public key not provided"
    } in
    report.overall_valid <- false;
    report.checks <- Slice.append report.checks sig_check;
    return (report, err_missing_public_key)
  );
  let (valid, serr) = vf_verify_attestation record pub_key in
  if serr <> no_error || not valid then (
    let sig_check = {
      name = "Author Ed25519 Signature";
      passed = false;
      message = vf_sprintf "signature rejected: %v" [serr]
    } in
    report.overall_valid <- false;
    report.checks <- Slice.append report.checks sig_check;
    return (report, err_signature_invalid)
  );
  report.checks <- Slice.append report.checks {
    name = "Author Ed25519 Signature";
    passed = true;
    message = vf_sprintf "signature valid for key %s" [record.authorship.signing_key_i_d]
  };
  let (prov, perr) = vf_compute_tree_provenance ctx v.git_runner repo_root record.repository.commit_hash in
  if perr <> no_error then (
    let tree_check = {
      name = "Git Tree Merkle Integrity";
      passed = false;
      message = vf_sprintf "failed to compute local tree provenance: %v" [perr]
    } in
    report.overall_valid <- false;
    report.checks <- Slice.append report.checks tree_check;
    return (report, vf_errorf "verifier: git tree computation failed: %w" [perr])
  );
  let computed_overall_hex = vf_bytes32_to_hex prov.overall_merkle_root in
  let computed_tree_hex = vf_bytes32_to_hex prov.tree_merkle_root in
  if computed_overall_hex <> record.repository.overall_merkle_root || computed_tree_hex <> record.repository.tree_merkle_root then (
    let tree_check = {
      name = "Git Tree Merkle Integrity";
      passed = false;
      message = vf_sprintf "Merkle root mismatch: expected overall %s, computed %s" [record.repository.overall_merkle_root; computed_overall_hex]
    } in
    report.overall_valid <- false;
    report.checks <- Slice.append report.checks tree_check;
    return (report, err_merkle_root_mismatch)
  );
  report.checks <- Slice.append report.checks {
    name = "Git Tree Merkle Integrity";
    passed = true;
    message = vf_sprintf "Merkle root matched: %s" [computed_overall_hex]
  };
  if record.notarization.r_f_c3161_token_base64 <> "" && not v.skip_t_s_a_check then (
    let (token_d_e_r, derr) = vf_b64_decode (vf_std_encoding ()) record.notarization.r_f_c3161_token_base64 in
    if derr <> no_error then (
      let ts_check = {
        name = "RFC 3161 Notarization Token";
        passed = false;
        message = vf_sprintf "invalid base64 token: %v" [derr]
      } in
      report.overall_valid <- false;
      report.checks <- Slice.append report.checks ts_check;
      return (report, err_timestamp_invalid)
    );
    let (signing_time, verr) = vf_notarize_verify token_d_e_r (vf_b32_slice prov.overall_merkle_root) in
    if verr <> no_error then (
      let ts_check = {
        name = "RFC 3161 Notarization Token";
        passed = false;
        message = vf_sprintf "timestamp verification rejected: %v" [verr]
      } in
      report.overall_valid <- false;
      report.checks <- Slice.append report.checks ts_check;
      return (report, err_timestamp_invalid)
    );
    report.timestamp <- signing_time;
    report.checks <- Slice.append report.checks {
      name = "RFC 3161 Notarization Token";
      passed = true;
      message = vf_sprintf "timestamp verified at %s by %s" [vf_time_format signing_time (vf_rfc3339 ()); record.notarization.t_s_a_authority]
    }
  ) else (
    report.checks <- Slice.append report.checks {
      name = "RFC 3161 Notarization Token";
      passed = true;
      message = "TSA token skipped or unanchored (local-only proof)"
    }
  );
  (report, no_error)
