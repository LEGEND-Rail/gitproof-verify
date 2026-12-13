val leaf_prefix : unit -> byte
val node_prefix : unit -> byte
val err_empty_leaves : unit -> error
val err_index_bounds : unit -> error
val err_invalid_proof : unit -> error
val hash_node : bytes32 -> bytes32 -> bytes32
val hash_leaf : byte slice -> bytes32
val compute_root : bytes32 slice -> (bytes32 * error)
val generate_proof : bytes32 slice -> go_int -> (bytes32 slice * error)
val verify_proof : bytes32 -> bytes32 slice -> go_int -> bytes32 -> go_int -> bool
val bytes32_to_hex : bytes32 -> string
