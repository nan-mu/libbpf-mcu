# libbpf-mcu

Build XDP programs for XPOST on ESP32-C3. LLVM AOT compiles C independently for RV32IMC with the ILP32 ABI and no FPU. The host JIT translates eBPF to RV32IM. The rBPF image contains eBPF with map indices.

## Host tools

Install Cargo and Rust, Ninja, LLVM with the BPF and RISC-V backends, and LLD. The build prefers Homebrew LLVM on macOS. Set `LIBBPF_MCU_CLANG`, `LIBBPF_MCU_LLD`, `LIBBPF_MCU_OBJDUMP` or `LIBBPF_MCU_NINJA` to select specific executables. Install `7zz` or `7z` for local release archives.

Initialize the pinned PREVAIL submodule and build it using its [build instructions](prevail/README.md#building). The default verifier is `prevail/bin/prevail`. Set `PREVAIL` to use an existing executable. Cargo fetches XPOST dependencies at the revision pinned in `Cargo.lock`.

```sh
cargo run --locked -p mcu -- doctor
cargo run --locked -p mcu -- build
cargo run --locked -p mcu -- build -c firewall --bpf-only
cargo run --locked -p mcu -- build -c just_tx --modes llvm-aot,jit
```

A default build produces the three portable modes for all 15 programs under `experiments/`. Use `-c STEM` for a selected program or `--inputs FILE ...` for explicit C sources. `--force` rebuilds the selected programs. `--build-dir DIR` selects the output root and defaults to `build/` inside the checkout. See [output directory ownership](docs/artifacts.md#build-and-clean) before reusing a directory.

From another working directory, pass `--manifest-path /path/to/libbpf-mcu/Cargo.toml` to `cargo run`. Ninja runs from the checkout root. Relative `--build-dir` and `--inputs` paths resolve from the invocation directory.

Inspect the generated graph and the verified program index with these commands.

```sh
ninja -f build/build.ninja -t commands firewall
ninja -f build/build.ninja -t graph firewall
cargo run --locked -p mcu-object -- verify --build-dir build
```

See the [artifact and release reference](docs/artifacts.md), [architecture map](docs/architecture.md), and [benchmark protocols](docs/benchmarks.md).

## Tests

```sh
cargo test --locked --workspace --exclude xpost-jit-oracle
```

See the [test guide](tests/README.md) for the real toolchain tests, full matrix, native reference comparisons and Oracle.

## Current status (`efbee4e`)

- **Build matrix:** all 15 programs under `experiments/` (including `map_array` and `map_hash`; `just_tx.c` removed `rxcnt` in `2363761`) build across all 3 portable modes and pass PREVAIL plus `mcu-object verify`.
- **Recent fixes (PR #11 / PR #12):**
  - `MOV32` zero-extension fast path restricted to `dst == src`; `SHT_RELA` non-zero addends, `sym_idx == 0`, and non-`SHT_STRTAB` rejected.
  - `host_abi`: `HASH` insertion validates/snapshots value bytes before copying key and setting `used = 1`; `delete`, `lookup`, `align4`, and `hash_stride` use checked arithmetic and bounds checks.
  - `Reloc::map_lddw_symbol` unifies `MapLddw` validation across `crates/mcu-jit` and the runtime linker (`apply_relocations`); [jit/XPOST-ABI.md](jit/XPOST-ABI.md) matches `check.rs`.
- **Differential Oracle:** against pinned `rbpf v0.4.1`, the raw suite at `16cbb75` had **8,222 pass / 27 fail / 523 unsupported** out of 8,772. All 27 failures occur in the upper 32 bits after unsigned `MOD32` by zero, where pinned `rbpf` omits RFC 9669 §4.1 zero extension. With probe-side `MOD32` zero-extension replay (`efbee4e`), the suite reports **8,249 pass / 0 fail / 523 unsupported** while keeping raw diffs in each case `detail`.
- **Cross-tool verification:** Sailspan (`2631ffb`) completed a separate static/symbolic Stage 2 rerun against `efbee4e` (36/39 comparable machines byte-identical to historical `917cceb7`; network strict `effects` 14/15 `Equivalent` with only `firewall-jit` at 6 vs 12 barriers, isolated 15/15 `Equivalent`; EXB2 v6 single fixed 8,258B requests 24/24 `Equivalent`; no new QEMU run). See `sailspan/docs/stage2/README.md`.

## License

Repository code is licensed under [MIT](LICENSE). SDK headers retain their SPDX licenses. The PREVAIL submodule and its dependencies retain their own notices.
