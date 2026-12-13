type bytes_buffer = external "bytes.Buffer"

external mk_byte : int -> byte = "$const"
external mk_errors_new : string -> error = "errors.New" [@@inline]
external mk_sprintf : string -> any list... -> string = "fmt.Sprintf"
external mk_sha256_sum : byte slice -> bytes32 = "crypto/sha256.Sum256" [@@inline]
external mk_b32_slice : bytes32 -> byte slice = "$slice"
external mk_buf_write_byte : bytes_buffer ptr -> byte -> error = ".WriteByte" [@@inline]
external mk_buf_write : bytes_buffer ptr -> byte slice -> (go_int * error) = ".Write" [@@inline]
external mk_buf_bytes : bytes_buffer ptr -> byte slice = ".Bytes" [@@inline]

(** RFC 6962 Domain Separation Prefixes *)
let leaf_prefix : byte = mk_byte 0
let node_prefix : byte = mk_byte 1

let err_empty_leaves : error = mk_errors_new "merklizer: cannot compute root of empty leaf set"
let err_index_bounds : error = mk_errors_new "merklizer: leaf index out of bounds"
let err_invalid_proof : error = mk_errors_new "merklizer: invalid proof"

(** HashNode computes sha256 of 0x01 || left || right following RFC 6962. *)
let hash_node (left : bytes32) (right : bytes32) : bytes32 =
  let buf : bytes_buffer = zero_val () in
  let _ = mk_buf_write_byte (addr buf) node_prefix in
  let (_, _) = mk_buf_write (addr buf) (mk_b32_slice left) in
  let (_, _) = mk_buf_write (addr buf) (mk_b32_slice right) in
  mk_sha256_sum (mk_buf_bytes (addr buf))

(** HashLeaf computes sha256 of 0x00 || data following RFC 6962. *)
let hash_leaf (data : byte slice) : bytes32 =
  let buf : bytes_buffer = zero_val () in
  let _ = mk_buf_write_byte (addr buf) leaf_prefix in
  let (_, _) = mk_buf_write (addr buf) data in
  mk_sha256_sum (mk_buf_bytes (addr buf))

(** ComputeRoot builds a Merkle tree from leaves and returns the root hash.
Odd node at a level is PROMOTED unchanged (never duplicated), closing CVE-2012-2459. *)
let compute_root (leaves : bytes32 slice) : (bytes32 * error) =
  let n = int_of_go_int (Slice.length leaves) in
  if n = 0 then
    return (zero_val (), err_empty_leaves);
  if n = 1 then
    return (leaves.(0), no_error);
  let current = ref (Slice.make 0 : bytes32 slice) in
  for i = 0 to n - 1 do
    current := Slice.append !current leaves.(i)
  done;
  while int_of_go_int (Slice.length !current) > 1 do
    let cur = !current in
    let cur_len = int_of_go_int (Slice.length cur) in
    let next = ref (Slice.make 0 : bytes32 slice) in
    let i = ref 0 in
    while !i < cur_len do
      if !i + 1 = cur_len then
        next := Slice.append !next cur.(!i)
      else
        next := Slice.append !next (hash_node cur.(!i) cur.(!i + 1));
      i := !i + 2
    done;
    current := !next
  done;
  ((!current).(0), no_error)

(** GenerateProof computes the Merkle audit path for the leaf at index. *)
let generate_proof (leaves : bytes32 slice) (index : go_int) : (bytes32 slice * error) =
  let n = int_of_go_int (Slice.length leaves) in
  if n = 0 then
    return (zero_val (), err_empty_leaves);
  let idx0 = int_of_go_int index in
  if idx0 < 0 || idx0 >= n then
    return (zero_val (), err_index_bounds);
  if n = 1 then
    return (zero_val (), no_error);
  let proof = ref (Slice.make 0 : bytes32 slice) in
  let current = ref (Slice.make 0 : bytes32 slice) in
  for i = 0 to n - 1 do
    current := Slice.append !current leaves.(i)
  done;
  let idx = ref idx0 in
  while int_of_go_int (Slice.length !current) > 1 do
    let cur = !current in
    let cur_len = int_of_go_int (Slice.length cur) in
    let next = ref (Slice.make 0 : bytes32 slice) in
    let i = ref 0 in
    while !i < cur_len do
      if !i + 1 = cur_len then (
        if !i = !idx then
          idx := int_of_go_int (Slice.length !next);
        next := Slice.append !next cur.(!i)
      ) else (
        if !i = !idx then (
          proof := Slice.append !proof cur.(!i + 1);
          idx := int_of_go_int (Slice.length !next)
        ) else if !i + 1 = !idx then (
          proof := Slice.append !proof cur.(!i);
          idx := int_of_go_int (Slice.length !next)
        );
        next := Slice.append !next (hash_node cur.(!i) cur.(!i + 1))
      );
      i := !i + 2
    done;
    current := !next
  done;
  (!proof, no_error)

(** VerifyProof verifies that leaf belongs to root at given index using proof path. *)
let verify_proof (leaf : bytes32) (proof : bytes32 slice) (index : go_int) (root : bytes32) (total_leaves : go_int) : bool =
  let total = int_of_go_int total_leaves in
  let idx0 = int_of_go_int index in
  let proof_len = int_of_go_int (Slice.length proof) in
  if total <= 0 || idx0 < 0 || idx0 >= total then
    return false;
  if total = 1 then
    return (leaf = root && proof_len = 0);
  let current = ref leaf in
  let idx = ref idx0 in
  let level_size = ref total in
  let proof_idx = ref 0 in
  while !level_size > 1 do
    let is_odd = (!level_size mod 2) = 1 in
    let is_last = !idx = !level_size - 1 in
    if is_odd && is_last then
      idx := !idx / 2
    else (
      if !proof_idx >= proof_len then
        return false;
      let sibling = proof.(!proof_idx) in
      proof_idx := !proof_idx + 1;
      if (!idx mod 2) = 0 then
        current := hash_node !current sibling
      else
        current := hash_node sibling !current;
      idx := !idx / 2
    );
    level_size := (!level_size + 1) / 2
  done;
  if !proof_idx <> proof_len then
    return false;
  !current = root

(** Bytes32ToHex returns standard 64-character lowercase hex encoding. *)
let bytes32_to_hex (b : bytes32) : string =
  mk_sprintf "%x" [mk_b32_slice b]
