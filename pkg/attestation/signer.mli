type ed25519_public_key = external "crypto/ed25519.PublicKey"
type ed25519_private_key = external "crypto/ed25519.PrivateKey"
type attestation_record = external "AttestationRecord"

val err_invalid_signature : unit -> error
val err_missing_key : unit -> error
val generate_key_pair : unit -> (ed25519_public_key * ed25519_private_key * error)
val public_key_fingerprint : ed25519_public_key -> string
val sign_attestation : attestation_record ptr -> ed25519_private_key -> error
val verify_attestation : attestation_record ptr -> ed25519_public_key -> (bool * error)
