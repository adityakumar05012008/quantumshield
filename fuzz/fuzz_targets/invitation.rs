#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| qs_fuzz::invitation(data));
