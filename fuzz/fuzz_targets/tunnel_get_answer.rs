#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| gpst_core::fuzzing::tunnel_get_answer(data));
