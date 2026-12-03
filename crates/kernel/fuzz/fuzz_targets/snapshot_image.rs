#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| kernel::fuzz_api::snapshot_image(data));
