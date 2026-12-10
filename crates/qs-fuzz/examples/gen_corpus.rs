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
        ("transfer", seeds::transfer()),
        ("network", seeds::network()),
        ("storage", seeds::storage()),
    ] {
        let dir = out.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        for (i, input) in inputs.iter().enumerate() {
            std::fs::write(dir.join(format!("seed-{i:02}")), input).unwrap();
        }
        println!("{name}: {} seeds -> {}", inputs.len(), dir.display());
    }
    // Inputs that once failed an oracle (`tests/regressions/<target>-<what>.bin`) seed their target too.
    let reg = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/regressions");
    for entry in std::fs::read_dir(&reg).unwrap() {
        let path = entry.unwrap().path();
        let file = path.file_name().unwrap().to_string_lossy().into_owned();
        let target = file.split('-').next().unwrap();
        std::fs::copy(&path, out.join(target).join(format!("regression-{file}"))).unwrap();
        println!("{target}: + {file}");
    }
}
