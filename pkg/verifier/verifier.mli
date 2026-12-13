type context_t = external "context.Context"
type time_t = external "time.Time"
type ed25519_public_key = external "crypto/ed25519.PublicKey"
type git_runner = external "github.com/legendrail/gitproof-verify/pkg/gitenv.GitRunner"
type attestation_record = external "github.com/legendrail/gitproof-verify/pkg/attestation.AttestationRecord"

type check_result = {
  name: string;
  passed: bool;
  message: string;
}

type verification_report = {
  overall_valid: bool;
  commit_hash: string;
  author: string;
  signing_key_i_d: string;
  timestamp: time_t;
  checks: check_result slice;
}

type verifier = {
  git_runner: git_runner;
  skip_t_s_a_check: bool;
}

val err_merkle_root_mismatch : unit -> error
val err_signature_invalid : unit -> error
val err_timestamp_invalid : unit -> error
val err_commit_mismatch : unit -> error
val err_missing_attestation : unit -> error
val err_missing_public_key : unit -> error
val new_ : git_runner -> verifier ptr
val (v : verifier ptr) verifier__m__verify_offline : context_t -> string -> attestation_record ptr -> ed25519_public_key -> (verification_report ptr * error)
