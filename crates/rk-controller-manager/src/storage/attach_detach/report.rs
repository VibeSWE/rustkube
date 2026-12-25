//! The body of a `Node.status.volumesAttached` write.

use rk_api_core::AttachedVolume;
use rk_api_meta::write_json_string;

/// Merge patch replacing `status.volumesAttached`; with `rv`, the write is
/// preconditioned on the node's `resourceVersion`.
pub(super) fn volumes_attached_patch(rv: Option<&str>, entries: &[AttachedVolume]) -> Vec<u8> {
    let mut out = b"{".to_vec();
    if let Some(rv) = rv {
        out.extend_from_slice(br#""metadata":{"resourceVersion":"#);
        write_json_string(rv, &mut out);
        out.extend_from_slice(b"},");
    }
    out.extend_from_slice(br#""status":{"volumesAttached":["#);
    for (i, v) in entries.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(br#"{"name":"#);
        write_json_string(&v.name, &mut out);
        out.extend_from_slice(br#","devicePath":"#);
        write_json_string(&v.device_path, &mut out);
        out.push(b'}');
    }
    out.extend_from_slice(b"]}}");
    out
}
