#![no_main]

//! Parse arbitrary request targets (`/path?query`) with every HTTP method.
//! This is the unauthenticated edge of the apiserver: routing, percent
//! decoding and per-verb query conversion must reject garbage without
//! panicking or looping.

use libfuzzer_sys::fuzz_target;
use rk_wire::{Method, UrlScratch, parse_request};

const METHODS: [Method; 7] = [
    Method::Get,
    Method::Head,
    Method::Post,
    Method::Put,
    Method::Patch,
    Method::Delete,
    Method::Options,
];

fuzz_target!(|data: &[u8]| {
    let Ok(target) = std::str::from_utf8(data) else {
        return;
    };
    let mut scratch = UrlScratch::new();
    for method in METHODS {
        let _ = parse_request(method, target, &mut scratch);
        scratch.reset();
    }
});
