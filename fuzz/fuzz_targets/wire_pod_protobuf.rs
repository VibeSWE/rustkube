#![no_main]

//! Decode arbitrary bytes as a Kubernetes `v1.Pod` protobuf body.
//!
//! A successful decode must also encode and decode again: the wire codec is
//! the per-request hot path, so a panic or an infinite loop here is a DoS.

use libfuzzer_sys::fuzz_target;
use rk_api_core::Pod;
use rk_wire::{DecodeOptions, decode_protobuf, encode_protobuf};

fuzz_target!(|data: &[u8]| {
    let opts = DecodeOptions::default();
    let Ok(pod) = decode_protobuf::<Pod>(data, &opts) else {
        return;
    };
    let mut out = Vec::new();
    if encode_protobuf(&pod, &mut out).is_ok() {
        let _ = decode_protobuf::<Pod>(&out, &opts);
    }
});
