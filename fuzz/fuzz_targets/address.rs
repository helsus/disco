#![no_main]
#![expect(dead_code, reason = "the module has helpers the target does not call")]

#[path = "../../src/address.rs"]
mod address;

use address::{Address, Domain};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|s: &str| {
    if let Ok(d) = Domain::parse(s) {
        assert!(d.as_str().bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'));
        assert_eq!(Domain::parse(d.as_str()), Ok(d));
    }
    if let Some(d) = Domain::from_host(s) {
        assert_eq!(Domain::parse(d.as_str()), Ok(d));
    }
    if let Ok(a) = Address::parse(s) {
        assert_eq!(Address::parse(&a.to_string()), Ok(a));
    }
});
