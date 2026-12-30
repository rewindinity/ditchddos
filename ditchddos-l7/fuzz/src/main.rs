//! One binary for every target of `ditchddos_l7::fuzzing`, chosen by `FUZZ_TARGET`.
#![no_main]

use ditchddos_l7::fuzzing::{TARGETS, Target};
use std::sync::OnceLock;

static TARGET: OnceLock<Target> = OnceLock::new();

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let target = TARGET.get_or_init(|| {
        let name = std::env::var("FUZZ_TARGET").unwrap_or_default();
        let known = TARGETS.iter().find(|(known, _)| *known == name);
        known
            .unwrap_or_else(|| {
                panic!(
                    "FUZZ_TARGET is one of {:?}",
                    TARGETS.iter().map(|(name, _)| name).collect::<Vec<_>>()
                )
            })
            .1
    });
    target(data);
});
