type context_t = external "context.Context"
type time_t = external "time.Time"
type time_month = external "time.Month"
type time_location = external "time.Location"
type duration = external "time.Duration"
type io_reader = external "io.Reader"
type io_read_closer = external "io.ReadCloser"
type big_int = external "math/big.Int"
type crypto_hash = external "crypto.Hash"
type http_header = external "net/http.Header"
type base64_encoding = external "encoding/base64.Encoding"
type x509_certificate = external "crypto/x509.Certificate"
type x509_cert_pool = external "crypto/x509.CertPool"
type x509_ext_key_usage = external "crypto/x509.ExtKeyUsage"

type http_client = external "net/http.Client" {
  timeout : duration
}

type http_request = external "net/http.Request" {
  header : http_header
}

type http_response = external "net/http.Response" {
  status_code : go_int;
  body : io_read_closer
}

type request_options = external "github.com/digitorus/timestamp.RequestOptions" {
  hash : crypto_hash;
  certificates : bool;
  nonce : big_int ptr
}

type timestamp_t = external "github.com/digitorus/timestamp.Timestamp" {
  hashed_message : byte slice;
  time : time_t;
  nonce : big_int ptr;
  certificates : (x509_certificate ptr) slice
}

type x509_verify_options = external "crypto/x509.VerifyOptions" {
  roots : x509_cert_pool ptr;
  intermediates : x509_cert_pool ptr;
  current_time : time_t;
  key_usages : x509_ext_key_usage slice
}

(** TimestampResult contains the RFC 3161 timestamp response. *)
type timestamp_result = {
  raw_token_d_e_r : byte slice;
  base64_token : string;
  time : time_t;
  authority : string
}

(** Timestamper obtains an RFC 3161 timestamp over SHA-256(payload). *)
type timestamper = external "interface{ Timestamp(ctx context.Context, payload []byte) (*TimestampResult, error) }"

(** Config configures the HTTP RFC 3161 client. *)
type config = {
  u_r_l : string;
  authority : string;
  timeout : duration;
  client : http_client ptr
}

type __http_timestamper = {
  __url : string;
  __authority : string;
  __client : http_client ptr
}

(** MockTimestamper provides deterministic responses for offline tests. *)
type mock_timestamper = {
  fixed_time : time_t;
  authority : string;
  err : error
}

external nz_errors_new : string -> error = "errors.New" [@@inline]
external nz_errorf : string -> any list... -> error = "fmt.Errorf"
external nz_i64_of_duration : duration -> int = "int64"
external nz_duration_of_i64 : int -> duration = "time.Duration"
external nz_second : unit -> duration = "$var:time.Second"
external nz_http_as_timestamper : __http_timestamper ptr -> timestamper = "Timestamper"
external nz_rand_reader : unit -> io_reader = "$var:crypto/rand.Reader"
external nz_rand_int : io_reader -> big_int ptr -> (big_int ptr * error) = "crypto/rand.Int" [@@inline]
external nz_big_new_int : int -> big_int ptr = "math/big.NewInt" [@@inline]
external nz_uint : int -> uint = "uint"
external nz_big_lsh : big_int ptr -> big_int ptr -> uint -> big_int ptr = ".Lsh" [@@inline]
external nz_big_cmp : big_int ptr -> big_int ptr -> go_int = ".Cmp" [@@inline]
external nz_sha256_hash : unit -> crypto_hash = "$var:crypto.SHA256"
external nz_bytes_reader : byte slice -> io_reader = "bytes.NewReader" [@@inline]
external nz_create_request : io_reader -> request_options ptr -> (byte slice * error) = "github.com/digitorus/timestamp.CreateRequest" [@@inline]
external nz_method_post : unit -> string = "$var:net/http.MethodPost"
external nz_new_request : context_t -> string -> string -> io_reader -> (http_request ptr * error) = "net/http.NewRequestWithContext" [@@inline]
external nz_header_set : http_header -> string -> string -> unit = ".Set" [@@inline]
external nz_client_do : http_client ptr -> http_request ptr -> (http_response ptr * error) = ".Do" [@@inline]
external nz_limit_reader : io_read_closer -> int -> io_reader = "io.LimitReader" [@@inline]
external nz_read_all : io_reader -> (byte slice * error) = "io.ReadAll" [@@inline]
external nz_close : io_read_closer -> error = ".Close" [@@inline]
external nz_status_ok : unit -> go_int = "$var:net/http.StatusOK"
external nz_parse_response : byte slice -> (timestamp_t ptr * error) = "github.com/digitorus/timestamp.ParseResponse" [@@inline]
external nz_sha256_sum : byte slice -> bytes32 = "crypto/sha256.Sum256" [@@inline]
external nz_b32_slice : bytes32 -> byte slice = "$slice"
external nz_bytes_equal : byte slice -> byte slice -> bool = "bytes.Equal" [@@inline]
external nz_std_encoding : unit -> base64_encoding ptr = "$var:encoding/base64.StdEncoding"
external nz_b64_encode : base64_encoding ptr -> byte slice -> string = ".EncodeToString" [@@inline]
external nz_time_utc : time_t -> time_t = ".UTC" [@@inline]
external nz_time_is_zero : time_t -> bool = ".IsZero" [@@inline]
external nz_time_format : time_t -> string -> string = ".Format" [@@inline]
external nz_rfc3339 : unit -> string = "$var:time.RFC3339"
external nz_month : int -> time_month = "$const"
external nz_utc_loc : unit -> time_location ptr = "$var:time.UTC"
external nz_time_date : go_int -> time_month -> go_int -> go_int -> go_int -> go_int -> go_int -> time_location ptr -> time_t = "time.Date" [@@inline]
external nz_str_bytes : string -> byte slice = "[]byte"
external nz_new_cert_pool : unit -> x509_cert_pool ptr = "crypto/x509.NewCertPool" [@@inline]
external nz_pool_add_cert : x509_cert_pool ptr -> x509_certificate ptr -> unit = ".AddCert" [@@inline]
external nz_ext_key_usage_ts : unit -> x509_ext_key_usage = "$var:crypto/x509.ExtKeyUsageTimeStamping"
external nz_cert_verify : x509_certificate ptr -> x509_verify_options -> ((x509_certificate ptr slice) slice * error) = ".Verify" [@@inline]

let err_empty_payload : error = nz_errors_new "notarize: cannot timestamp empty payload"
let err_invalid_status : error = nz_errors_new "notarize: invalid HTTP status from TSA server"
let err_digest_mismatch : error = nz_errors_new "notarize: token does not match payload digest"
let err_no_signer_certificate : error = nz_errors_new "notarize: token carries no signer certificate"
let err_nonce_mismatch : error = nz_errors_new "notarize: token nonce does not match request"

(** New returns an HTTP Timestamper configured for the specified TSA endpoint. *)
let new_ (cfg : config) : timestamper =
  let client =
    if is_nil cfg.client then (
      let to_dur =
        if nz_i64_of_duration cfg.timeout = 0 then
          nz_duration_of_i64 (10 * nz_i64_of_duration (nz_second ()))
        else
          cfg.timeout
      in
      addr ({ timeout = to_dur } : http_client)
    ) else
      cfg.client
  in
  let auth =
    if cfg.authority = "" then
      cfg.u_r_l
    else
      cfg.authority
  in
  nz_http_as_timestamper (addr {
    __url = cfg.u_r_l;
    __authority = auth;
    __client = client
  })

(** ParseVerified parses a raw RFC 3161 response, checks the signature against the embedded certificate,
and confirms that the message imprint matches SHA-256(payload). *)
let parse_verified (token : byte slice) (payload : byte slice) : (timestamp_t ptr * error) =
  let (ts, err) = nz_parse_response token in
  if err <> no_error then
    return (Null, nz_errorf "notarize: parse token: %w" [err]);
  if int_of_go_int (Slice.length ts.certificates) = 0 then
    return (Null, err_no_signer_certificate);
  let sum = nz_sha256_sum payload in
  if not (nz_bytes_equal ts.hashed_message (nz_b32_slice sum)) then
    return (Null, err_digest_mismatch);
  (ts, no_error)

(** Timestamp requests an RFC 3161 timestamp token over the provided payload. *)
let (h : __http_timestamper ptr) __http_timestamper__m__timestamp (ctx : context_t) (payload : byte slice) : (timestamp_result ptr * error) =
  if int_of_go_int (Slice.length payload) = 0 then
    return (Null, err_empty_payload);
  let max_nonce = nz_big_lsh (nz_big_new_int 0) (nz_big_new_int 1) (nz_uint 128) in
  let (nonce, nerr) = nz_rand_int (nz_rand_reader ()) max_nonce in
  if nerr <> no_error then
    return (Null, nz_errorf "notarize: nonce generation failed: %w" [nerr]);
  let opts : request_options = {
    hash = nz_sha256_hash ();
    certificates = true;
    nonce = nonce
  } in
  let (req_bytes, cerr) = nz_create_request (nz_bytes_reader payload) (addr opts) in
  if cerr <> no_error then
    return (Null, nz_errorf "notarize: failed to create timestamp request: %w" [cerr]);
  let (req, rerr) = nz_new_request ctx (nz_method_post ()) h.__url (nz_bytes_reader req_bytes) in
  if rerr <> no_error then
    return (Null, nz_errorf "notarize: failed to build HTTP request: %w" [rerr]);
  nz_header_set req.header "Content-Type" "application/timestamp-query";
  nz_header_set req.header "Accept" "application/timestamp-reply";
  let (resp, derr) = nz_client_do h.__client req in
  if derr <> no_error then
    return (Null, nz_errorf "notarize: TSA request failed: %w" [derr]);
  defer (fun () -> let _ = nz_close resp.body in ());
  if resp.status_code <> nz_status_ok () then
    return (Null, nz_errorf "%w: HTTP %d" [err_invalid_status; resp.status_code]);
  let (resp_bytes, berr) = nz_read_all (nz_limit_reader resp.body 1048576) in
  if berr <> no_error then
    return (Null, nz_errorf "notarize: failed to read TSA response: %w" [berr]);
  let (ts, perr) = parse_verified resp_bytes payload in
  if perr <> no_error then
    return (Null, nz_errorf "notarize: response verification failed: %w" [perr]);
  if is_nil ts.nonce || nz_big_cmp ts.nonce nonce <> go_int_of_int 0 then
    return (Null, nz_errorf "notarize: %w" [err_nonce_mismatch]);
  (addr {
    raw_token_d_e_r = resp_bytes;
    base64_token = nz_b64_encode (nz_std_encoding ()) resp_bytes;
    time = nz_time_utc ts.time;
    authority = h.__authority
  }, no_error)

(** Verify validates a retained RFC 3161 token against the original payload bytes. *)
let verify (token : byte slice) (payload : byte slice) : (time_t * error) =
  let (ts, err) = parse_verified token payload in
  if err <> no_error then
    return (zero_val (), err);
  (nz_time_utc ts.time, no_error)

(** VerifyTSAAtGenTime validates the embedded TSA signer certificate chain
against the exact second the RFC 3161 token was minted (point-in-time LTV),
preventing false failures 5-10 years later when the TSA leaf cert expires. *)
let verify_t_s_a_at_gen_time (signer_cert : x509_certificate ptr) (intermediates : (x509_certificate ptr) slice) (roots : x509_cert_pool ptr) (gen_time : time_t) : error =
  let inter_pool = nz_new_cert_pool () in
  for i = 0 to Slice.length intermediates - 1 do
    nz_pool_add_cert inter_pool intermediates.(i)
  done;
  let usages = ref (Slice.make 0 : x509_ext_key_usage slice) in
  usages := Slice.append !usages (nz_ext_key_usage_ts ());
  let opts : x509_verify_options = {
    roots = roots;
    intermediates = inter_pool;
    current_time = nz_time_utc gen_time;
    key_usages = !usages
  } in
  let (_, err) = nz_cert_verify signer_cert opts in
  if err <> no_error then
    return (nz_errorf "TSA certificate chain invalid at genTime (%s): %w" [nz_time_format (nz_time_utc gen_time) (nz_rfc3339 ()); err]);
  no_error

let (m : mock_timestamper ptr) mock_timestamper__m__timestamp (_ctx : context_t) (payload : byte slice) : (timestamp_result ptr * error) =
  if m.err <> no_error then
    return (Null, m.err);
  if int_of_go_int (Slice.length payload) = 0 then
    return (Null, err_empty_payload);
  let t =
    if nz_time_is_zero m.fixed_time then
      nz_time_date (go_int_of_int 2026) (nz_month 10) (go_int_of_int 14) (go_int_of_int 21) (go_int_of_int 30) (go_int_of_int 0) (go_int_of_int 0) (nz_utc_loc ())
    else
      m.fixed_time
  in
  let auth =
    if m.authority = "" then
      "Mock TSA Authority"
    else
      m.authority
  in
  let dummy_d_e_r = nz_str_bytes "MOCK_RFC3161_TST_DER_BYTES" in
  (addr {
    raw_token_d_e_r = dummy_d_e_r;
    base64_token = nz_b64_encode (nz_std_encoding ()) dummy_d_e_r;
    time = t;
    authority = auth
  }, no_error)
