#![no_main]

#[path = "../../src/format/pox_request.rs"]
mod pox_request;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|s: &str| {
    if let Ok(r) = pox_request::read(s) {
        for field in [r.email, r.schema].into_iter().flatten() {
            assert!(field.len() <= 512);
        }
    }
});
