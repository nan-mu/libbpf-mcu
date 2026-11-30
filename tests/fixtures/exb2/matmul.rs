pub struct Case {
    pub label: &'static str,
    pub input: Vec<u8>,
    pub expected: Vec<u8>,
    pub action: u32,
}

impl Case {
    pub fn fits_diagnostic_budget(&self) -> bool {
        // The shared RV32 diagnostic allows one million instructions.
        !matches!(self.label, "max-n" | "max-rounds")
    }
}

const BYTES: usize = 8258;
const HEADER: usize = 64;

fn word(packet: &mut [u8], at: usize, value: u32) {
    packet[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn response(packet: &mut [u8], fields: [u32; 5]) {
    for (bytes, field) in packet[36..56].chunks_exact_mut(4).zip(fields) {
        bytes.copy_from_slice(&field.to_le_bytes());
    }
}

fn valid(
    label: &'static str,
    n: usize,
    rounds: u32,
    seed: u32,
    fill: u8,
    a: &[u32],
    b: &[u32],
) -> Case {
    assert_eq!((a.len(), b.len()), (n * n, n * n));
    let output = HEADER + 8 * n * n;
    let mut input = vec![0xcc; BYTES];
    input[..HEADER].fill(0);
    input[..8].copy_from_slice(b"EXB2\x02\x00\x40\x00");
    for (at, value) in [
        (8, 7),
        (12, n as u32),
        (16, rounds),
        (24, seed),
        (28, (8 * n * n) as u32),
        (32, (4 * n * n) as u32),
        (36, u32::MAX),
    ] {
        word(&mut input, at, value);
    }
    for (bytes, element) in input[HEADER..output]
        .chunks_exact_mut(4)
        .zip(a.iter().chain(b))
    {
        bytes.copy_from_slice(&element.to_le_bytes());
    }
    input[output..output + 4 * n * n].fill(fill);

    // Independent dot-product reference over rows of A and columns of B.
    let columns: Vec<Vec<_>> = (0..n)
        .map(|col| b.chunks_exact(n).map(|row| row[col]).collect())
        .collect();
    let c: Vec<u32> = a
        .chunks_exact(n)
        .flat_map(|row| {
            columns
                .iter()
                .map(move |col| row.iter().zip(col).map(|(x, y)| x * y).sum())
        })
        .collect();
    let (lo, hi) = (c[0], c[c.len() - 1]);
    let digest = (0..rounds).fold(seed ^ 0x811c_9dc5, |digest, round| {
        (digest.rotate_left(5) ^ lo).wrapping_add(hi ^ round ^ 0x9e37_79b9)
    });
    let mut expected = input.clone();
    response(&mut expected, [0, rounds, lo, hi, digest]);
    for (bytes, element) in expected[output..].chunks_exact_mut(4).zip(c) {
        bytes.copy_from_slice(&element.to_le_bytes());
    }
    Case {
        label,
        input,
        expected,
        action: 2,
    }
}

pub fn cases() -> Vec<Case> {
    let fixed = Case {
        label: "fixed-2x2",
        input: include_bytes!("matmul.input.bin").to_vec(),
        expected: include_bytes!("matmul.expected.bin").to_vec(),
        action: 2,
    };
    let mut cases = Vec::new();
    // Start with nonzero response words to check that every error clears them.
    // The last element of B and a filled Scratch catch writes before validation.
    for (label, at, value, status) in [
        ("bad-magic", 0, 0, 1),
        ("bad-version", 4, 0x0040_0003, 2),
        ("bad-header-size", 4, 0x003c_0002, 2),
        ("bad-task", 8, 6, 3),
        ("zero-n", 12, 0, 4),
        ("n-too-large", 12, 27, 4),
        ("zero-rounds", 16, 0, 4),
        ("rounds-too-large", 16, 65_537, 4),
        ("bad-variant", 20, 1, 6),
        ("bad-input-size", 28, 28, 5),
        ("bad-scratch-size", 32, 20, 5),
        ("reserved-first", 56, 1, 5),
        ("reserved-second", 60, 1, 5),
        ("invalid-a", 64, 256, 4),
        ("invalid-last-b", 92, 256, 4),
    ] {
        let mut input = fixed.input.clone();
        response(&mut input, [u32::MAX, 5, 4, 3, 2]);
        word(&mut input, at, value);
        let mut expected = input.clone();
        response(&mut expected, [status, 0, 0, 0, 0]);
        cases.push(Case {
            label,
            input,
            expected,
            action: 0,
        });
    }
    for (label, len) in [("short-packet", BYTES - 1), ("long-packet", BYTES + 1)] {
        let mut input = fixed.input.clone();
        input.resize(len, 0xff);
        cases.push(Case {
            label,
            expected: input.clone(),
            input,
            action: 0,
        });
    }
    // Feed the checked first response back as input for the same request.
    let repeated = Case {
        label: "repeat-2x2",
        input: fixed.expected.clone(),
        expected: fixed.expected.clone(),
        action: fixed.action,
    };
    cases.extend([fixed, repeated]);

    let a = [1, 0, 3, 4, 5, 0, 7, 8, 9];
    let b = [9, 7, 8, 6, 4, 5, 3, 1, 2];
    let identity = [1, 0, 0, 0, 1, 0, 0, 0, 1];
    cases.extend([
        valid("single-1x1", 1, 1, 17, 0x77, &[33], &[14]),
        valid("asymmetric-3x3", 3, 5, 0xfedc_ba98, 0x19, &a, &b),
        valid("identity-3x3", 3, 1, 0, 0x5a, &a, &identity),
        valid("zero-3x3", 3, 2, 41, 0xff, &[0; 9], &b),
        valid("max-n", 26, 1, 2, 0x63, &[255; 676], &[255; 676]),
        valid("max-rounds", 1, 65_536, 23, 0x8b, &[255], &[217]),
    ]);
    cases
}
