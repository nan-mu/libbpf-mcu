# EXB2 compute

Each XDP entry validates the 8258-byte EXB2 request and runs the requested rounds. It writes the status, last result and digest in place. Success returns `XDP_PASS`. Invalid requests return `XDP_ABORTED`. Tasks 0 through 7 use no maps or helpers.

| Program | Workload |
| --- | --- |
| `noop` | Dispatch and result publication with no input |
| `prime` | Count primes and report the last one |
| `log2` | Integer floor logarithms on u32 or u64 words |
| `copy` | Copy input to scratch |
| `fletcher32` | Compute a checksum on little-endian u16 words |
| `bsort` | Bubble sort u32 words in scratch |
| `strcmp` | Compare two bounded NUL-terminated strings |
| `matmul` | Multiply two square u32 matrices and write the complete product |

Build a selected program with `cargo run --locked -p mcu -- build -c copy`. [Buffer layout and known request](../../docs/benchmarks.md#exb2-compute-abi)

## Map workloads

Tasks 8 (`map_array`) and 9 (`map_hash`) use eight u32 keys and u32 values.
Each round sets key i to i + 1 for keys 0 through 7.
Variant 0 reads key i modulo 8 with `bpf_map_lookup_elem` and adds the value to a sum.
Variant 1 overwrites that key with i + 11 using `bpf_map_update_elem` and sums the submitted values.
Each variant runs n operations, starting at i = 0. Use 1 to 128 operations and no input or scratch bytes.
Both variants read all eight keys at the end. The second result weights each final value by key plus one.
The digest covers both results for every round. A failed helper aborts with status 8.
Timing includes initialization and readback. The first Hash round can include insertion.
