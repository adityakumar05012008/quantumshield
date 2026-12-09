//! Writes the seed inputs as a cargo-fuzz corpus: `cargo run -p qs-fuzz --example gen_corpus -- fuzz/corpus`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::print_stdout)] // dev tool

#[path = "../tests/seeds/mod.rs"]
mod seeds;

fn main() {
    let out = std::path::PathBuf::from(std::env::args().nth(1).unwrap_or_else(|| "fuzz/corpus".into()));
    for (name, inputs) in [
        ("decoders", seeds::decoders()),
        ("invitation", seeds::invitation()),
        ("handshake", seeds::handshake()),
        ("session", seeds::session()),
    ] {
        let dir = out.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        for (i, input) in inputs.iter().enumerate() {
            std::fs::write(dir.join(format!("seed-{i:02}")), input).unwrap();
        }
        println!("{name}: {} seeds -> {}", inputs.len(), dir.display());
    }
}
