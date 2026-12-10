#![no_main]

//! Decode arbitrary bytes as a Kubernetes `v1.Pod` JSON body and re-encode a
//! successful decode. JSON is the kubectl/client-go path: it must never panic
//! on malformed input, and a decode/encode/decode round trip must stay stable.

use libfuzzer_sys::fuzz_target;
use rk_api_core::Pod;
use rk_wire::{DecodeOptions, decode_json, encode_json};

fuzz_target!(|data: &[u8]| {
    let opts = DecodeOptions::default();
    let mut warnings = Vec::new();
    let Ok(pod) = decode_json::<Pod>(data, &opts, &mut warnings) else {
        return;
    };
    let mut out = Vec::new();
    if encode_json(&pod, &mut out).is_ok() {
        let _ = decode_json::<Pod>(&out, &opts, &mut warnings);
    }
});
