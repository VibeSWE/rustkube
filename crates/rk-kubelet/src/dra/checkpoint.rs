//! `dra_manager_state` checkpoint codec (H3).
//!
//! A line-oriented, hex-escaped text format (like `device_manager_state`):
//!
//! ```text
//! v1
//! C <claim uid> <namespace> <name> <phase: P|R|U>
//! D <claim uid> <driver> <skips: -|p|u|pu> <devices: - | NodePrepareResourceResponse protobuf>
//! P <claim uid> <pod uid>
//! S <pod uid> <pod claim name> <claim uid>
//! ```
//!
//! Every field but the phase and skip flags is hex-encoded, so no value can
//! inject a separator. `D` and `P` records must follow their `C` record; the
//! file as a whole is integrity-checked by [`crate::checkpoint::CheckpointDir`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use rk_csi_node::NodePrepareResourceResponse;
use rk_csi_node::proto::Message;

use super::{ClaimPhase, DraState, DriverState, PreparedClaim};
use crate::devices::{hex, unhex};

const VERSION: &str = "v1";

fn h(s: &str) -> String {
    hex(s.as_bytes())
}

/// Serializes `st` (deterministic: every map is ordered).
pub(super) fn encode(st: &DraState) -> String {
    let mut out = format!("{VERSION}\n");
    for c in st.claims.values() {
        let phase = match c.phase {
            ClaimPhase::Preparing => 'P',
            ClaimPhase::Prepared => 'R',
            ClaimPhase::Unpreparing => 'U',
        };
        let uid = h(&c.uid);
        let _w = writeln!(
            out,
            "C\t{uid}\t{}\t{}\t{phase}",
            h(&c.namespace),
            h(&c.name)
        );
        for (driver, ds) in &c.drivers {
            let skips = match (ds.skip_prepare, ds.skip_unprepare) {
                (false, false) => "-",
                (true, false) => "p",
                (false, true) => "u",
                (true, true) => "pu",
            };
            let devices = ds.devices.as_ref().map_or_else(
                || "-".to_owned(),
                |devices| {
                    hex(&NodePrepareResourceResponse {
                        devices: devices.clone(),
                        error: String::new(),
                    }
                    .encode_to_vec())
                },
            );
            let _w = writeln!(out, "D\t{uid}\t{}\t{skips}\t{devices}", h(driver));
        }
        for pod in &c.pods {
            let _w = writeln!(out, "P\t{uid}\t{}", h(pod));
        }
    }
    for (pod, slots) in &st.pod_claims {
        for (slot, uid) in slots {
            let _w = writeln!(out, "S\t{}\t{}\t{}", h(pod), h(slot), h(uid));
        }
    }
    out
}

/// Parses a checkpoint written by [`encode`].
///
/// # Errors
/// Unknown version, malformed record, or a record for an unknown claim.
pub(super) fn decode(raw: &[u8]) -> Result<DraState, String> {
    let bad = |why: &str| format!("checkpoint {}: {why}", super::DRA_CHECKPOINT_FILE);
    let text = core::str::from_utf8(raw).map_err(|_utf8| bad("not UTF-8"))?;
    let mut lines = text.lines();
    if lines.next() != Some(VERSION) {
        return Err(bad("unknown version"));
    }
    let field = |s: &str| {
        unhex(s)
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or_else(|| bad("malformed field"))
    };
    let mut st = DraState::default();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        match f.as_slice() {
            ["C", uid, ns, name, phase] => {
                let phase = match *phase {
                    "P" => ClaimPhase::Preparing,
                    "R" => ClaimPhase::Prepared,
                    "U" => ClaimPhase::Unpreparing,
                    _ => return Err(bad("unknown claim phase")),
                };
                let uid = field(uid)?;
                let claim = PreparedClaim {
                    namespace: field(ns)?,
                    name: field(name)?,
                    uid: uid.clone(),
                    drivers: BTreeMap::new(),
                    pods: BTreeSet::new(),
                    phase,
                };
                if st.claims.insert(uid, claim).is_some() {
                    return Err(bad("duplicate claim"));
                }
            }
            ["D", uid, driver, skips, devices] => {
                let (skip_prepare, skip_unprepare) = match *skips {
                    "-" => (false, false),
                    "p" => (true, false),
                    "u" => (false, true),
                    "pu" => (true, true),
                    _ => return Err(bad("malformed driver skips")),
                };
                let devices = match *devices {
                    "-" => None,
                    enc => {
                        let bytes = unhex(enc).ok_or_else(|| bad("malformed devices"))?;
                        let resp = NodePrepareResourceResponse::decode(&bytes)
                            .map_err(|_decode| bad("malformed devices"))?;
                        Some(resp.devices)
                    }
                };
                let claim = st
                    .claims
                    .get_mut(&field(uid)?)
                    .ok_or_else(|| bad("driver of unknown claim"))?;
                claim.drivers.insert(
                    field(driver)?,
                    DriverState {
                        skip_prepare,
                        skip_unprepare,
                        devices,
                    },
                );
            }
            ["P", uid, pod] => {
                let pod = field(pod)?;
                st.claims
                    .get_mut(&field(uid)?)
                    .ok_or_else(|| bad("pod of unknown claim"))?
                    .pods
                    .insert(pod);
            }
            ["S", pod, slot, uid] => {
                st.pod_claims
                    .entry(field(pod)?)
                    .or_default()
                    .insert(field(slot)?, field(uid)?);
            }
            _ => return Err(bad("malformed record")),
        }
    }
    Ok(st)
}
