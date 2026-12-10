//! Replays a saved fuzz input against one target: `cargo run -p qs-fuzz --example replay -- <target> <file>`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::print_stdout)] // dev tool

fn main() {
    let mut args = std::env::args().skip(1);
    let target = args.next().expect("target: decoders | invitation | handshake | session");
    let data = std::fs::read(args.next().expect("input file")).unwrap();
    match target.as_str() {
        "decoders" => qs_fuzz::decoders(&data),
        "invitation" => qs_fuzz::invitation(&data),
        "handshake" => qs_fuzz::handshake(&data),
        "session" => println!("{:?}", qs_fuzz::session_report(&data)),
        other => panic!("unknown target {other}"),
    }
    println!("no oracle failure");
}
