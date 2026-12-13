type context_t = external "context.Context"
type time_t = external "time.Time"
type duration = external "time.Duration"
type http_client = external "net/http.Client"
type x509_certificate = external "crypto/x509.Certificate"
type x509_cert_pool = external "crypto/x509.CertPool"
type timestamp_t = external "github.com/digitorus/timestamp.Timestamp"

type timestamp_result = {
  raw_token_d_e_r: byte slice;
  base64_token: string;
  time: time_t;
  authority: string;
}

type timestamper = external "interface{ Timestamp(ctx context.Context, payload []byte) (*TimestampResult, error) }"

type config = {
  u_r_l: string;
  authority: string;
  timeout: duration;
  client: http_client ptr;
}

type __http_timestamper

type mock_timestamper = {
  fixed_time: time_t;
  authority: string;
  err: error;
}

val err_empty_payload : unit -> error
val err_invalid_status : unit -> error
val err_digest_mismatch : unit -> error
val err_no_signer_certificate : unit -> error
val err_nonce_mismatch : unit -> error
val new_ : config -> timestamper
val parse_verified : byte slice -> byte slice -> (timestamp_t ptr * error)
val (h : __http_timestamper ptr) __http_timestamper__m__timestamp : context_t -> byte slice -> (timestamp_result ptr * error)
val verify : byte slice -> byte slice -> (time_t * error)
val verify_t_s_a_at_gen_time : x509_certificate ptr -> x509_certificate ptr slice -> x509_cert_pool ptr -> time_t -> error
val (m : mock_timestamper ptr) mock_timestamper__m__timestamp : context_t -> byte slice -> (timestamp_result ptr * error)
