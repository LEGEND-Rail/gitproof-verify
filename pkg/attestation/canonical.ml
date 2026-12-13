type bytes_buffer = external "bytes.Buffer"

external cn_json_marshal : any -> (byte slice * error) = "encoding/json.Marshal" [@@inline]
external cn_json_marshal_str : string -> (byte slice * error) = "encoding/json.Marshal" [@@inline]
external cn_json_marshal_f64 : float -> (byte slice * error) = "encoding/json.Marshal" [@@inline]
external cn_json_unmarshal : byte slice -> any ptr -> error = "encoding/json.Unmarshal" [@@inline]
external cn_errorf : string -> any list... -> error = "fmt.Errorf"
external cn_sort_strings : string slice -> unit = "sort.Strings" [@@inline]
external cn_buf_write_string : bytes_buffer ptr -> string -> (go_int * error) = ".WriteString" [@@inline]
external cn_buf_write_byte : bytes_buffer ptr -> byte -> error = ".WriteByte" [@@inline]
external cn_buf_write : bytes_buffer ptr -> byte slice -> (go_int * error) = ".Write" [@@inline]
external cn_buf_bytes : bytes_buffer ptr -> byte slice = ".Bytes" [@@inline]
external cn_byte : int -> byte = "$const"

let rec __encode_canonical (buf : bytes_buffer ptr) (v : any) : error =
  if is_nil v then (
    let (_, _) = cn_buf_write_string buf "null" in
    no_error
  ) else
    match v with
    | (val_ : bool) ->
      if val_ then (
        let (_, _) = cn_buf_write_string buf "true" in
        no_error
      ) else (
        let (_, _) = cn_buf_write_string buf "false" in
        no_error
      )
    | (val_ : string) ->
      let (b, err) = cn_json_marshal_str val_ in
      if err <> no_error then
        err
      else (
        let (_, _) = cn_buf_write buf b in
        no_error
      )
    | (val_ : float) ->
      let (b, err) = cn_json_marshal_f64 val_ in
      if err <> no_error then
        err
      else (
        let (_, _) = cn_buf_write buf b in
        no_error
      )
    | (val_ : any slice) ->
      let _ = cn_buf_write_byte buf (cn_byte 91) in
      for i = 0 to Slice.length val_ - 1 do
        if i > 0 then (
          let _ = cn_buf_write_byte buf (cn_byte 44) in
          ()
        );
        let err = __encode_canonical buf val_.(i) in
        if err <> no_error then
          return err
      done;
      let _ = cn_buf_write_byte buf (cn_byte 93) in
      no_error
    | (val_ : (string, any) map) ->
      let _ = cn_buf_write_byte buf (cn_byte 123) in
      let keys = ref (Slice.make_cap 0 (Map.length val_) : string slice) in
      for (k, _) in unordered val_ do
        keys := Slice.append !keys k
      done;
      cn_sort_strings !keys;
      for i = 0 to Slice.length !keys - 1 do
        if i > 0 then (
          let _ = cn_buf_write_byte buf (cn_byte 44) in
          ()
        );
        let k = (!keys).(i) in
        let (key_bytes, kerr) = cn_json_marshal_str k in
        if kerr <> no_error then
          return kerr;
        let (_, _) = cn_buf_write buf key_bytes in
        let _ = cn_buf_write_byte buf (cn_byte 58) in
        let verr = __encode_canonical buf val_.(k) in
        if verr <> no_error then
          return verr
      done;
      let _ = cn_buf_write_byte buf (cn_byte 125) in
      no_error
    | _ ->
      cn_errorf "unsupported canonical type: %T" [v]

(** Canonicalize takes an arbitrary Go value, marshals it, and normalizes it
according to RFC 8785 JSON Canonicalization Scheme (JCS).
Recursively sorts object keys and removes formatting whitespace. *)
let canonicalize (v : any) : (byte slice * error) =
  let (raw, err) = cn_json_marshal v in
  if err <> no_error then
    return (zero_val (), cn_errorf "canonicalize: marshal failed: %w" [err]);
  let decoded : any = zero_val () in
  let uerr = cn_json_unmarshal raw (addr decoded) in
  if uerr <> no_error then
    return (zero_val (), cn_errorf "canonicalize: unmarshal failed: %w" [uerr]);
  let buf : bytes_buffer = zero_val () in
  let eerr = __encode_canonical (addr buf) decoded in
  if eerr <> no_error then
    return (zero_val (), cn_errorf "canonicalize: canonical encoding failed: %w" [eerr]);
  (cn_buf_bytes (addr buf), no_error)
