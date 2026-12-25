//! Reproduce raw rBPF MOD32 failures and check the RFC 9669 §4.1 replay.
//!
//! `cargo run --manifest-path jit/oracle/Cargo.toml --release --example modzero`
//!
//! Only the rBPF side receives the extra MOV32. The JIT runs the original
//! program. Check every remapped branch independently before counting a match.

use xpost_jit::isa::*;
use xpost_jit::Insn;
use xpost_jit_oracle::{fuzz, probes, run};

fn is_lddw(i: Insn) -> bool {
    i.class() == CLASS_LD && i.size() == SIZE_DW && i.mode() == MODE_IMM
}

fn high32_only(o: &run::Outcome) -> bool {
    let (j, r) = match (&o.jit.mem, &o.oracle.mem) {
        (Some(j), Some(r)) => (j, r),
        _ => return false,
    };
    let lo = run::DATA as usize;
    (0..probes::SCRATCH).step_by(8).all(|k| {
        let jv = u64::from_le_bytes(j[lo + k..lo + k + 8].try_into().unwrap());
        let rv = u64::from_le_bytes(r[k..k + 8].try_into().unwrap());
        jv as u32 == rv as u32
    }) && o.jit.r0.map(|v| v as u32) == o.oracle.r0.map(|v| v as u32)
}

/// A broken offset remap could make the transformed program exit early and
/// leave both memories zero, which would pass for the wrong reason. Require
/// every jump to land on the same instruction it landed on before.
fn remap_preserves_targets(orig: &[Insn], out: &[Insn]) -> bool {
    let mut wide = vec![false; orig.len()];
    let mut pc = 0;
    while pc < orig.len() {
        if is_lddw(orig[pc]) {
            wide[pc + 1] = true;
            pc += 2;
        } else {
            pc += 1;
        }
    }
    let mut map = vec![0usize; orig.len() + 1];
    let mut n = 0;
    for pc in 0..orig.len() {
        map[pc] = n;
        n += 1;
        if !wide[pc]
            && orig[pc].class() == CLASS_ALU
            && orig[pc].op() == ALU_MOD
            && orig[pc].off == 0
            && (orig[pc].src_is_reg() || orig[pc].imm == 0)
        {
            n += 1;
        }
    }
    if n != out.len() {
        return false;
    }
    for pc in 0..orig.len() {
        let i = orig[pc];
        let jumps =
            matches!(i.class(), CLASS_JMP | CLASS_JMP32) && !matches!(i.op(), JMP_EXIT | JMP_CALL);
        if !jumps {
            continue;
        }
        let target = (pc as i32 + 1 + i.off as i32) as usize;
        let at = map[pc];
        let landed = (at as i32 + 1 + out[at].off as i32) as usize;
        // The target may itself be a jump, whose off is legitimately rewritten.
        let same =
            |a: Insn, b: Insn| (a.code, a.dst, a.src, a.imm) == (b.code, b.dst, b.src, b.imm);
        if landed != map[target] || !same(out[landed], orig[target]) {
            return false;
        }
    }
    true
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let seeds: Vec<u64> = if args.is_empty() {
        (1..=2000).collect()
    } else {
        args.iter().map(|s| s.parse().unwrap()).collect()
    };
    let mut failing = 0;
    let mut explained = 0;
    let mut unexplained = Vec::new();
    for seed in seeds {
        let insns = fuzz::program(seed, 16);
        let transformed = run::with_mod32_zext(&insns).expect("invalid remapped branch");
        assert!(
            remap_preserves_targets(&insns, &transformed),
            "seed{seed} changed jump targets"
        );
        let base = run::check_probe(&insns, probes::SCRATCH);
        if base.status != run::Status::Fail {
            continue;
        }
        failing += 1;
        let forced = run::check_isa_probe(&insns, probes::SCRATCH);
        let ok = forced.status == run::Status::Pass;
        let low = high32_only(&base);
        println!(
            "seed{seed:<5} baseline={:?} high32_only={low} forced_zero_extend={:?} {}",
            base.status,
            forced.status,
            if ok { "EXPLAINED" } else { "NOT EXPLAINED" }
        );
        if ok {
            explained += 1;
        } else {
            unexplained.push(seed);
            println!("    residual: {}", forced.detail);
        }
    }
    println!(
        "\n{failing} failing seeds, {explained} explained by the rBPF MOD32 zero-divisor rule"
    );
    if !unexplained.is_empty() {
        panic!("not explained: {unexplained:?}");
    }
}
