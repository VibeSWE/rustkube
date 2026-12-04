//! Binary-size probe, FieldDesc engine: decode a Pod/PodList from JSON (fieldValidation=Warn)
//! or `k8s\0` protobuf, then write it back as JSON and as protobuf. Exercises every codec path.

#![allow(
    unreachable_pub,
    clippy::print_stderr,
    clippy::exit,
    clippy::map_unwrap_or
)]

use std::io::Write as _;

#[path = "common/kind.rs"]
mod kind;

use rk_apigen_spike::json::{self, FieldValidation};
use rk_apigen_spike::{Object, Pod, PodList, envelope};

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("{msg}");
    std::process::exit(1);
}

fn main() {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| fail("usage: size_fielddesc <file>"));
    let data = std::fs::read(&path).unwrap_or_else(|e| fail(e));
    let pb = data.starts_with(&envelope::MAGIC);
    let list = if pb {
        envelope::open(&data)
            .map(|(e, _)| e.kind == "PodList")
            .unwrap_or_else(|e| fail(e))
    } else {
        kind::json_is_pod_list(&data)
    };
    let mut obj: Box<dyn Object> = if list {
        Box::<PodList>::default()
    } else {
        Box::<Pod>::default()
    };
    if pb {
        envelope::decode(&data, obj.as_mut()).unwrap_or_else(|e| fail(e));
    } else {
        for w in json::decode_object(&data, obj.as_mut(), FieldValidation::Warn)
            .unwrap_or_else(|e| fail(e))
        {
            eprintln!("warning: {w}");
        }
    }
    let mut out = Vec::with_capacity(data.len() * 2);
    json::encode_object(obj.as_ref(), &mut out).unwrap_or_else(|e| fail(e));
    envelope::encode(obj.as_ref(), &mut out);
    if let Err(e) = std::io::stdout().write_all(&out) {
        fail(e);
    }
}
