#![no_main]

#[path = "../../src/ui/accept.rs"]
mod accept;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|s: &str| {
    for (range, q) in accept::ranges(s) {
        assert!(q <= 1000);
        assert!(!range.contains([',', ';']));
        assert_eq!(range, range.trim());
    }
});
