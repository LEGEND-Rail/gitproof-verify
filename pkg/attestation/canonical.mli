type bytes_buffer = external "bytes.Buffer"

val __encode_canonical : bytes_buffer ptr -> any -> error
val canonicalize : any -> (byte slice * error)
