package attestation

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

func sgRandReader() io.Reader {
	return rand.Reader
}
func sgPrivKeySize() int {
	return ed25519.PrivateKeySize
}
func sgPubKeySize() int {
	return ed25519.PublicKeySize
}
func sgB32Slice(arg0 [32]byte) []byte {
	return arg0[:]
}
func sgStdEncoding() *base64.Encoding {
	return base64.StdEncoding
}

var ErrInvalidSignature error = errors.New("signer: invalid signature")
var ErrMissingKey error = errors.New("signer: missing key")

// GenerateKeyPair generates a new cryptographic Ed25519 key pair for author sealing.
func GenerateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(sgRandReader())
	_ = pub
	_ = priv
	_ = err
	if err != nil {
		return ed25519.PublicKey{}, ed25519.PrivateKey{}, fmt.Errorf("signer: key generation failed: %w", err)
	}
	return pub, priv, nil
}

// PublicKeyFingerprint computes a SHA-256 fingerprint for public key identification.
func PublicKeyFingerprint(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	_ = h
	return hex.EncodeToString(sgB32Slice(h))
}

// SignAttestation canonicalizes the unsigned record and attaches an Ed25519 author signature.
func SignAttestation(record *AttestationRecord, priv ed25519.PrivateKey) error {
	if len(priv) != sgPrivKeySize() {
		return ErrMissingKey
	}
	pubId := func() string {
		_scrut1 := priv.Public()
		_ = _scrut1
		if pub, _ok2 := _scrut1.(ed25519.PublicKey); _ok2 {
			_ = pub
			return PublicKeyFingerprint(pub)
		}
		return ""
	}()
	_ = pubId
	record.Authorship.SigningKeyID = pubId
	unsigned := record.ToUnsigned()
	_ = unsigned
	canonicalBytes, err := Canonicalize(unsigned)
	_ = canonicalBytes
	_ = err
	if err != nil {
		return fmt.Errorf("signer: canonicalization failed: %w", err)
	}
	sigBytes := ed25519.Sign(priv, canonicalBytes)
	_ = sigBytes
	record.Signature = SignatureInfo{Algorithm: "ed25519", SignatureBase64: sgStdEncoding().EncodeToString(sigBytes)}
	return nil
}

// VerifyAttestation verifies that the Ed25519 signature on record is valid against pubKey.
func VerifyAttestation(record *AttestationRecord, pubKey ed25519.PublicKey) (bool, error) {
	if len(pubKey) != sgPubKeySize() {
		return false, ErrMissingKey
	}
	if record.Signature.Algorithm != "ed25519" {
		return false, fmt.Errorf("signer: unsupported signature algorithm %q", record.Signature.Algorithm)
	}
	sigBytes, err := sgStdEncoding().DecodeString(record.Signature.SignatureBase64)
	_ = sigBytes
	_ = err
	if err != nil {
		return false, fmt.Errorf("signer: invalid base64 signature: %w", err)
	}
	unsigned := record.ToUnsigned()
	_ = unsigned
	canonicalBytes, cerr := Canonicalize(unsigned)
	_ = canonicalBytes
	_ = cerr
	if cerr != nil {
		return false, fmt.Errorf("signer: canonicalization failed: %w", cerr)
	}
	valid := ed25519.Verify(pubKey, canonicalBytes, sigBytes)
	_ = valid
	if !valid {
		return false, ErrInvalidSignature
	}
	return true, nil
}
