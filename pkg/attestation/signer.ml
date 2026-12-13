type io_reader = external "io.Reader"
type ed25519_public_key = external "crypto/ed25519.PublicKey"
type ed25519_private_key = external "crypto/ed25519.PrivateKey"
type base64_encoding = external "encoding/base64.Encoding"
type unsigned_record = external "UnsignedRecord"

type authorship_info = external "AuthorshipInfo" {
  signing_key_i_d : string
}

type signature_info = external "SignatureInfo" {
  algorithm : string;
  signature_base64 : string
}

type attestation_record = external "AttestationRecord" {
  authorship : authorship_info;
  signature : signature_info
}

external sg_errors_new : string -> error = "errors.New" [@@inline]
external sg_errorf : string -> any list... -> error = "fmt.Errorf"
external sg_rand_reader : unit -> io_reader = "$var:crypto/rand.Reader"
external sg_generate_key : io_reader -> (ed25519_public_key * ed25519_private_key * error) = "crypto/ed25519.GenerateKey" [@@inline]
external sg_priv_key_size : unit -> go_int = "$var:crypto/ed25519.PrivateKeySize"
external sg_pub_key_size : unit -> go_int = "$var:crypto/ed25519.PublicKeySize"
external sg_priv_len : ed25519_private_key -> go_int = "len" [@@inline]
external sg_pub_len : ed25519_public_key -> go_int = "len" [@@inline]
external sg_priv_public : ed25519_private_key -> any = ".Public" [@@inline]
external sg_sign : ed25519_private_key -> byte slice -> byte slice = "crypto/ed25519.Sign" [@@inline]
external sg_verify : ed25519_public_key -> byte slice -> byte slice -> bool = "crypto/ed25519.Verify" [@@inline]
external sg_sha256_sum : ed25519_public_key -> bytes32 = "crypto/sha256.Sum256" [@@inline]
external sg_b32_slice : bytes32 -> byte slice = "$slice"
external sg_hex_encode : byte slice -> string = "encoding/hex.EncodeToString" [@@inline]
external sg_std_encoding : unit -> base64_encoding ptr = "$var:encoding/base64.StdEncoding"
external sg_b64_encode : base64_encoding ptr -> byte slice -> string = ".EncodeToString" [@@inline]
external sg_b64_decode : base64_encoding ptr -> string -> (byte slice * error) = ".DecodeString" [@@inline]
external sg_to_unsigned : attestation_record ptr -> unsigned_record = ".ToUnsigned" [@@inline]
external sg_canonicalize : unsigned_record -> (byte slice * error) = "Canonicalize" [@@inline]

let err_invalid_signature : error = sg_errors_new "signer: invalid signature"
let err_missing_key : error = sg_errors_new "signer: missing key"

(** GenerateKeyPair generates a new cryptographic Ed25519 key pair for author sealing. *)
let generate_key_pair () : (ed25519_public_key * ed25519_private_key * error) =
  let (pub, priv, err) = sg_generate_key (sg_rand_reader ()) in
  if err <> no_error then
    return (zero_val (), zero_val (), sg_errorf "signer: key generation failed: %w" [err]);
  (pub, priv, no_error)

(** PublicKeyFingerprint computes a SHA-256 fingerprint for public key identification. *)
let public_key_fingerprint (pub : ed25519_public_key) : string =
  let h = sg_sha256_sum pub in
  sg_hex_encode (sg_b32_slice h)

(** SignAttestation canonicalizes the unsigned record and attaches an Ed25519 author signature. *)
let sign_attestation (record : attestation_record ptr) (priv : ed25519_private_key) : error =
  if sg_priv_len priv <> sg_priv_key_size () then
    return err_missing_key;
  let pub_id =
    match sg_priv_public priv with
    | (pub : ed25519_public_key) -> public_key_fingerprint pub
    | _ -> ""
  in
  record.authorship.signing_key_i_d <- pub_id;
  let unsigned = sg_to_unsigned record in
  let (canonical_bytes, err) = sg_canonicalize unsigned in
  if err <> no_error then
    return (sg_errorf "signer: canonicalization failed: %w" [err]);
  let sig_bytes = sg_sign priv canonical_bytes in
  record.signature <- {
    algorithm = "ed25519";
    signature_base64 = sg_b64_encode (sg_std_encoding ()) sig_bytes
  };
  no_error

(** VerifyAttestation verifies that the Ed25519 signature on record is valid against pubKey. *)
let verify_attestation (record : attestation_record ptr) (pub_key : ed25519_public_key) : (bool * error) =
  if sg_pub_len pub_key <> sg_pub_key_size () then
    return (false, err_missing_key);
  if record.signature.algorithm <> "ed25519" then
    return (false, sg_errorf "signer: unsupported signature algorithm %q" [record.signature.algorithm]);
  let (sig_bytes, err) = sg_b64_decode (sg_std_encoding ()) record.signature.signature_base64 in
  if err <> no_error then
    return (false, sg_errorf "signer: invalid base64 signature: %w" [err]);
  let unsigned = sg_to_unsigned record in
  let (canonical_bytes, cerr) = sg_canonicalize unsigned in
  if cerr <> no_error then
    return (false, sg_errorf "signer: canonicalization failed: %w" [cerr]);
  let valid = sg_verify pub_key canonical_bytes sig_bytes in
  if not valid then
    return (false, err_invalid_signature);
  (true, no_error)
