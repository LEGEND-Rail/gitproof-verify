package notarize

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/digitorus/timestamp"
	"io"
	"math/big"
	"net/http"
	"time"
)

// TimestampResult contains the RFC 3161 timestamp response.
type TimestampResult struct {
	RawTokenDER []byte
	Base64Token string
	Time        time.Time
	Authority   string
}

// Timestamper obtains an RFC 3161 timestamp over SHA-256(payload).
type Timestamper interface {
	Timestamp(ctx context.Context, payload []byte) (*TimestampResult, error)
}

// Config configures the HTTP RFC 3161 client.
type Config struct {
	URL       string
	Authority string
	Timeout   time.Duration
	Client    *http.Client
}
type httpTimestamper struct {
	url       string
	authority string
	client    *http.Client
}

// MockTimestamper provides deterministic responses for offline tests.
type MockTimestamper struct {
	FixedTime time.Time
	Authority string
	Err       error
}

func nzI64OfDuration(arg0 time.Duration) int64 {
	return int64(arg0)
}
func nzDurationOfI64(arg0 int64) time.Duration {
	return time.Duration(arg0)
}
func nzSecond() time.Duration {
	return time.Second
}
func nzHttpAsTimestamper(arg0 *httpTimestamper) Timestamper {
	return Timestamper(arg0)
}
func nzRandReader() io.Reader {
	return rand.Reader
}
func nzUint(arg0 int64) uint {
	return uint(arg0)
}
func nzSha256Hash() crypto.Hash {
	return crypto.SHA256
}
func nzMethodPost() string {
	return http.MethodPost
}
func nzStatusOk() int {
	return http.StatusOK
}
func nzB32Slice(arg0 [32]byte) []byte {
	return arg0[:]
}
func nzStdEncoding() *base64.Encoding {
	return base64.StdEncoding
}
func nzRfc3339() string {
	return time.RFC3339
}
func nzUtcLoc() *time.Location {
	return time.UTC
}
func nzStrBytes(arg0 string) []byte {
	return []byte(arg0)
}
func nzExtKeyUsageTs() x509.ExtKeyUsage {
	return x509.ExtKeyUsageTimeStamping
}

var ErrEmptyPayload error = errors.New("notarize: cannot timestamp empty payload")
var ErrInvalidStatus error = errors.New("notarize: invalid HTTP status from TSA server")
var ErrDigestMismatch error = errors.New("notarize: token does not match payload digest")
var ErrNoSignerCertificate error = errors.New("notarize: token carries no signer certificate")
var ErrNonceMismatch error = errors.New("notarize: token nonce does not match request")

// New returns an HTTP Timestamper configured for the specified TSA endpoint.
func New(cfg Config) Timestamper {
	client := func() *http.Client {
		if cfg.Client == nil {
			toDur := func() time.Duration {
				if nzI64OfDuration(cfg.Timeout) == 0 {
					return nzDurationOfI64(10 * nzI64OfDuration(nzSecond()))
				}
				return cfg.Timeout
			}()
			_ = toDur
			return &http.Client{Timeout: toDur}
		}
		return cfg.Client
	}()
	_ = client
	auth := func() string {
		if cfg.Authority == "" {
			return cfg.URL
		}
		return cfg.Authority
	}()
	_ = auth
	return nzHttpAsTimestamper(&httpTimestamper{url: cfg.URL, authority: auth, client: client})
}

// ParseVerified parses a raw RFC 3161 response, checks the signature against the embedded certificate,
// and confirms that the message imprint matches SHA-256(payload).
func ParseVerified(token []byte, payload []byte) (*timestamp.Timestamp, error) {
	ts, err := timestamp.ParseResponse(token)
	_ = ts
	_ = err
	if err != nil {
		return nil, fmt.Errorf("notarize: parse token: %w", err)
	}
	if int64(len(ts.Certificates)) == 0 {
		return nil, ErrNoSignerCertificate
	}
	sum := sha256.Sum256(payload)
	_ = sum
	if !bytes.Equal(ts.HashedMessage, nzB32Slice(sum)) {
		return nil, ErrDigestMismatch
	}
	return ts, nil
}

// Timestamp requests an RFC 3161 timestamp token over the provided payload.
func (h *httpTimestamper) Timestamp(ctx context.Context, payload []byte) (*TimestampResult, error) {
	if int64(len(payload)) == 0 {
		return nil, ErrEmptyPayload
	}
	maxNonce := big.NewInt(0).Lsh(big.NewInt(1), nzUint(128))
	_ = maxNonce
	nonce, nerr := rand.Int(nzRandReader(), maxNonce)
	_ = nonce
	_ = nerr
	if nerr != nil {
		return nil, fmt.Errorf("notarize: nonce generation failed: %w", nerr)
	}
	opts := timestamp.RequestOptions{Hash: nzSha256Hash(), Certificates: true, Nonce: nonce}
	_ = opts
	reqBytes, cerr := timestamp.CreateRequest(bytes.NewReader(payload), &opts)
	_ = reqBytes
	_ = cerr
	if cerr != nil {
		return nil, fmt.Errorf("notarize: failed to create timestamp request: %w", cerr)
	}
	req, rerr := http.NewRequestWithContext(ctx, nzMethodPost(), h.url, bytes.NewReader(reqBytes))
	_ = req
	_ = rerr
	if rerr != nil {
		return nil, fmt.Errorf("notarize: failed to build HTTP request: %w", rerr)
	}
	req.Header.Set("Content-Type", "application/timestamp-query")
	req.Header.Set("Accept", "application/timestamp-reply")
	resp, derr := h.client.Do(req)
	_ = resp
	_ = derr
	if derr != nil {
		return nil, fmt.Errorf("notarize: TSA request failed: %w", derr)
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != nzStatusOk() {
		return nil, fmt.Errorf("%w: HTTP %d", ErrInvalidStatus, resp.StatusCode)
	}
	respBytes, berr := io.ReadAll(io.LimitReader(resp.Body, 1048576))
	_ = respBytes
	_ = berr
	if berr != nil {
		return nil, fmt.Errorf("notarize: failed to read TSA response: %w", berr)
	}
	ts, perr := ParseVerified(respBytes, payload)
	_ = ts
	_ = perr
	if perr != nil {
		return nil, fmt.Errorf("notarize: response verification failed: %w", perr)
	}
	if ts.Nonce == nil || ts.Nonce.Cmp(nonce) != int(0) {
		return nil, fmt.Errorf("notarize: %w", ErrNonceMismatch)
	}
	return &TimestampResult{RawTokenDER: respBytes, Base64Token: nzStdEncoding().EncodeToString(respBytes), Time: ts.Time.UTC(), Authority: h.authority}, nil
}

// Verify validates a retained RFC 3161 token against the original payload bytes.
func Verify(token []byte, payload []byte) (time.Time, error) {
	ts, err := ParseVerified(token, payload)
	_ = ts
	_ = err
	if err != nil {
		return time.Time{}, err
	}
	return ts.Time.UTC(), nil
}

// VerifyTSAAtGenTime validates the embedded TSA signer certificate chain
// against the exact second the RFC 3161 token was minted (point-in-time LTV),
// preventing false failures 5-10 years later when the TSA leaf cert expires.
func VerifyTSAAtGenTime(signerCert *x509.Certificate, intermediates []*x509.Certificate, roots *x509.CertPool, genTime time.Time) error {
	interPool := x509.NewCertPool()
	_ = interPool
	for i, _hi1 := 0, len(intermediates); i < _hi1; i++ {
		interPool.AddCert(intermediates[i])
	}
	usages := make([]x509.ExtKeyUsage, 0)
	_ = usages
	usages = append(usages, nzExtKeyUsageTs())
	opts := x509.VerifyOptions{Roots: roots, Intermediates: interPool, CurrentTime: genTime.UTC(), KeyUsages: usages}
	_ = opts
	_, err := signerCert.Verify(opts)
	_ = err
	if err != nil {
		return fmt.Errorf("TSA certificate chain invalid at genTime (%s): %w", genTime.UTC().Format(nzRfc3339()), err)
	}
	return nil
}
func (m *MockTimestamper) Timestamp(ctx context.Context, payload []byte) (*TimestampResult, error) {
	if m.Err != nil {
		return nil, m.Err
	}
	if int64(len(payload)) == 0 {
		return nil, ErrEmptyPayload
	}
	t := func() time.Time {
		if m.FixedTime.IsZero() {
			return time.Date(int(2026), time.Month(10), int(14), int(21), int(30), int(0), int(0), nzUtcLoc())
		}
		return m.FixedTime
	}()
	_ = t
	auth := func() string {
		if m.Authority == "" {
			return "Mock TSA Authority"
		}
		return m.Authority
	}()
	_ = auth
	dummyDER := nzStrBytes("MOCK_RFC3161_TST_DER_BYTES")
	_ = dummyDER
	return &TimestampResult{RawTokenDER: dummyDER, Base64Token: nzStdEncoding().EncodeToString(dummyDER), Time: t, Authority: auth}, nil
}
