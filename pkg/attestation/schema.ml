type time_t = external "time.Time"

(** RepositoryInfo defines repository snapshot identifiers. *)
type repository_info = {
  origin_u_r_l : string `json:"origin_url"`;
  branch : string `json:"branch"`;
  commit_hash : string `json:"commit_hash"`;
  tree_hash : string `json:"tree_hash"`;
  tree_merkle_root : string `json:"tree_merkle_root"`;
  overall_merkle_root : string `json:"overall_merkle_root"`
}

(** AuthorshipInfo defines author identity and timestamps. *)
type authorship_info = {
  author_name : string `json:"author_name"`;
  author_email : string `json:"author_email"`;
  authored_timestamp : time_t `json:"authored_timestamp"`;
  committer_name : string `json:"committer_name,omitempty"`;
  committer_email : string `json:"committer_email,omitempty"`;
  committed_timestamp : time_t `json:"committed_timestamp,omitempty"`;
  signing_key_i_d : string `json:"signing_key_id"`
}

(** NotarizationInfo captures RFC 3161 TSA and on-chain ledger anchors. *)
type notarization_info = {
  t_s_a_authority : string `json:"tsa_authority,omitempty"`;
  t_s_a_timestamp : time_t `json:"tsa_timestamp,omitempty"`;
  r_f_c3161_token_base64 : string `json:"rfc3161_token_base64,omitempty"`;
  on_chain_batch_i_d : uint64 `json:"on_chain_batch_id,omitempty"`;
  on_chain_root : string `json:"on_chain_root,omitempty"`;
  on_chain_contract_addr : string `json:"on_chain_contract_addr,omitempty"`
}

(** SignatureInfo contains the cryptographic author seal. *)
type signature_info = {
  algorithm : string `json:"algorithm"`;
  signature_base64 : string `json:"signature_base64"`
}

(** AttestationRecord is the top-level immutable proof envelope. *)
type attestation_record = {
  version : string `json:"version"`;
  repository : repository_info `json:"repository"`;
  authorship : authorship_info `json:"authorship"`;
  notarization : notarization_info `json:"notarization"`;
  signature : signature_info `json:"signature"`
}

(** UnsignedRecord returns the payload structure used for cryptographic hashing and signing. *)
type unsigned_record = {
  version : string `json:"version"`;
  repository : repository_info `json:"repository"`;
  authorship : authorship_info `json:"authorship"`;
  notarization : notarization_info `json:"notarization"`
}

(** ToUnsigned converts an AttestationRecord into its pre-signature payload. *)
let (a : attestation_record ptr) attestation_record__m__to_unsigned () : unsigned_record =
  {
    version = a.version;
    repository = a.repository;
    authorship = a.authorship;
    notarization = a.notarization
  }

(** MarshalIndent formats the attestation record into clean human-readable JSON. *)
external sc_record_marshal_indent : attestation_record ptr -> string -> string -> (byte slice * error) = "encoding/json.MarshalIndent" [@@inline]

let (a : attestation_record ptr) attestation_record__m__marshal_indent () : (byte slice * error) =
  sc_record_marshal_indent a "" "  "
