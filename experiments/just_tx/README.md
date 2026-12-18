# Just TX

The workload matches unfragmented IPv4 UDP to port 8080 with the JTX1 request header. A hit swaps the Ethernet addresses and returns `XDP_TX`. The program uses no maps. Unmatched packets pass.

Build the portable modes with `cargo run --locked -p mcu -- build -c just_tx`. [Protocol reference](../../docs/benchmarks.md)
