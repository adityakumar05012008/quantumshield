//! Stable-toolchain mutation runner: every fuzz target over seed inputs plus deterministic
//! mutations (bit flips, byte overwrites, truncations, insertions, splices). This is a
//! smoke test, not a substitute for coverage-guided fuzzing (`fuzz/`, nightly + cargo-fuzz).
//!
//! Scale with `QS_FUZZ_ITERS=<n>` (per target; default small enough for CI).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

mod seeds;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
}

fn mutate(rng: &mut Rng, seeds: &[Vec<u8>], input: &mut Vec<u8>) {
    for _ in 0..=rng.below(4) {
        let len = input.len();
        match rng.below(6) {
            0 if len > 0 => {
                let p = rng.below(len);
                input[p] ^= 1 << rng.below(8);
            }
            1 if len > 0 => {
                let p = rng.below(len);
                input[p] = [0, 1, 0x7F, 0x80, 0xFF][rng.below(5)];
            }
            2 => input.truncate(rng.below(len + 1)),
            3 => {
                let p = rng.below(len + 1);
                input.insert(p, rng.next() as u8);
            }
            4 if !seeds.is_empty() => {
                let other = &seeds[rng.below(seeds.len())];
                let p = rng.below(len + 1);
                let q = rng.below(other.len() + 1);
                input.truncate(p);
                input.extend_from_slice(&other[q..]);
            }
            _ => {
                let p = rng.below(len + 1);
                let n = rng.below(16);
                input.splice(p..p, (0..n).map(|_| rng.next() as u8));
            }
        }
    }
}

fn iters(default: usize) -> usize {
    std::env::var("QS_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn run(name: &str, target: fn(&[u8]), seeds: Vec<Vec<u8>>, n: usize, seed: u64) {
    for s in &seeds {
        target(s);
    }
    let mut rng = Rng(seed);
    for i in 0..n {
        let mut input = if seeds.is_empty() { Vec::new() } else { seeds[rng.below(seeds.len())].clone() };
        mutate(&mut rng, &seeds, &mut input);
        let result = std::panic::catch_unwind(|| target(&input));
        if result.is_err() {
            let path = std::env::temp_dir().join(format!("qs-fuzz-{name}-crash-{i}.bin"));
            std::fs::write(&path, &input).unwrap();
            panic!("{name}: oracle failed on iteration {i}; input saved to {}", path.display());
        }
    }
}

#[test]
fn decoders() {
    run("decoders", qs_fuzz::decoders, seeds::decoders(), iters(20_000), 0x00DE_C0DE);
}

#[test]
fn invitation() {
    run("invitation", qs_fuzz::invitation, seeds::invitation(), iters(20_000), 0x1417);
}

#[test]
fn handshake() {
    run("handshake", qs_fuzz::handshake, seeds::handshake(), iters(300), 0x0045_4A4B);
}

#[test]
fn session() {
    run("session", qs_fuzz::session, seeds::session(), iters(400), 0x5E55);
}

#[test]
fn transfer() {
    run("transfer", qs_fuzz::transfer, seeds::transfer(), iters(10_000), 0x7EA5);
}

#[test]
fn network() {
    run("network", qs_fuzz::network, seeds::network(), iters(20_000), 0x0E75);
}

#[test]
fn storage() {
    run("storage", qs_fuzz::storage, seeds::storage(), iters(20_000), 0x05_70AE);
}

#[test]
fn honest_handshake_and_session_scripts_pass() {
    // Empty mutation script: the honest handshake must complete.
    qs_fuzz::handshake(&[]);
    // A long honest script with rekeys, key updates, fragmentation and close.
    qs_fuzz::session(&seeds::honest_session_script());
}
