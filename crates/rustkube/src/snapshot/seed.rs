//! `ctl snapshot restore <FILE> --ha-seed` (F-060): seeds offline HA voter data dirs
//! from a single-node or HA archive ([`rk_raft_store_snapshot::seed_ha`]).
//!
//! The CLI adds the **encryption precheck** the library cannot do (it carries no KMS):
//! before anything is created, FILE is streamed once and fully verified; the cluster
//! Secrets encryption marker (when present) must verify against the given KMS
//! configuration exactly as the HA server will verify it at startup, and **every**
//! `k8s:enc:` value must decrypt with it — whatever provider wrote it (a value no
//! provider of the configuration can decrypt, e.g. an `aescbc` / `aesgcm` / `secretbox`
//! envelope the RustKube server cannot read, is refused by name). The seed is then
//! bound to exactly that archive (`expect_sha256`).

use std::fs::File;
use std::io::{self, BufReader, Write};
use std::path::{Path, PathBuf};

use rk_raft_store_snapshot::{
    DEFAULT_MAX_CHECKPOINT_BYTES, Error, ErrorKind, HaSeedOptions, HaSeedReport, HaSeedTarget,
    SnapshotReader, hex, seed_ha,
};
use rustkube_server_single::ha_voter::{fnv1a_64_nonzero, parse_initial_cluster};
use rustkube_server_single::store::{
    KEY_SECRETS_ENCRYPTION_MARKER, KmsConfig, build_encryption_config, parse_kms_config_file,
    verify_encryption_marker,
};

use super::{Done, Failure, Parsed, num};
use crate::json::{self, Obj};

/// Flags only `--ha-seed` takes.
pub(super) const SEED_ONLY: [&str; 7] = [
    "--voter-id",
    "--data-dirs",
    "--cluster-token",
    "--kms-key-file",
    "--kms-config",
    "--kms-socket",
    "--unsafe-allow-volatile",
];
/// Plain-restore flags `--ha-seed` refuses.
const NOT_WITH_SEED: [&str; 5] = [
    "--data-dir-root",
    "--name",
    "--cluster-id",
    "--initial-cluster-token",
    "--force",
];
const ENC_PREFIX: &[u8] = b"k8s:enc:";

fn usage(msg: impl Into<String>) -> Failure {
    Failure::Usage(msg.into())
}

#[cold]
#[inline(never)]
fn refused(msg: String) -> Failure {
    Failure::Lib(Error::new(ErrorKind::Refused, msg))
}

/// `k8s:enc:<a>:<b>:<c>:` of an envelope (printable ASCII, bounded), for messages.
fn provider_of(value: &[u8]) -> String {
    let mut colons = 0;
    let end = value
        .iter()
        .take(128)
        .position(|&b| {
            colons += usize::from(b == b':');
            colons == 5 || !b.is_ascii_graphic()
        })
        .map_or(0, |i| i + 1);
    let head = value.get(..end).unwrap_or_default();
    if colons == 5 && head.iter().all(u8::is_ascii_graphic) {
        String::from_utf8_lossy(head).into_owned()
    } else {
        "k8s:enc:<unparsed>".to_owned()
    }
}

fn kms_config(p: &Parsed) -> Result<Option<KmsConfig>, Failure> {
    let given: Vec<&str> = ["--kms-key-file", "--kms-config", "--kms-socket"]
        .into_iter()
        .filter(|f| p.has(f))
        .collect();
    if given.len() > 1 {
        return Err(usage(
            "pass at most one of --kms-key-file, --kms-config or --kms-socket",
        ));
    }
    Ok(if let Some(f) = p.get("--kms-key-file") {
        Some(KmsConfig::key_file(f))
    } else if let Some(f) = p.get("--kms-socket") {
        Some(KmsConfig::unix_socket(f))
    } else if let Some(f) = p.get("--kms-config") {
        Some(parse_kms_config_file(Path::new(f)).map_err(|e| refused(format!("{e}")))?)
    } else {
        None
    })
}

/// Streams and verifies `file`; checks its encryption marker and decrypts every
/// `k8s:enc:` value with `kms` (module docs). Returns the archive's SHA-256.
fn check_encryption(file: &Path, kms: Option<&KmsConfig>) -> Result<[u8; 32], Failure> {
    let enc = kms
        .map(build_encryption_config)
        .transpose()
        .map_err(|e| refused(format!("initialize the KMS configuration: {e}")))?;
    let f = File::open(file).map_err(|e| {
        Failure::Lib(Error::new(
            ErrorKind::Io,
            format!("open snapshot `{}`: {e}", file.display()),
        ))
    })?;
    let mut inp = BufReader::with_capacity(256 * 1024, f);
    let mut r = SnapshotReader::open(&mut inp)?;
    while let Some(rec) = r.next_record()? {
        let e = &rec.entry;
        let key = String::from_utf8_lossy(&e.key);
        if e.key.as_ref() == KEY_SECRETS_ENCRYPTION_MARKER {
            verify_encryption_marker(&e.value, enc.as_ref()).map_err(|err| {
                refused(format!(
                    "the archive's cluster encryption marker does not match the given KMS \
                     configuration, so no seeded voter could start: {err}"
                ))
            })?;
            continue;
        }
        if !e.value.starts_with(ENC_PREFIX) {
            continue;
        }
        let provider = provider_of(&e.value);
        let Some(enc) = &enc else {
            return Err(refused(format!(
                "`{key}` is encrypted at rest ({provider}): pass the cluster's \
                 --kms-key-file, --kms-config or --kms-socket"
            )));
        };
        enc.decrypt_value(&e.key, &e.value).map_err(|err| {
            refused(format!(
                "`{key}` ({provider}) does not decrypt with the given KMS configuration, \
                 so a seeded cluster could not serve it: {err}"
            ))
        })?;
    }
    r.sha256()
        .ok_or_else(|| Failure::Lib(Error::new(ErrorKind::Corrupt, "archive not fully verified")))
}

/// `restore <FILE> --ha-seed …`.
pub(super) fn cmd_seed(p: &Parsed, file: &Path) -> Result<Done, Failure> {
    if let Some(f) = NOT_WITH_SEED.into_iter().find(|f| p.has(f)) {
        return Err(usage(format!("--ha-seed cannot be combined with {f}")));
    }
    let token = p.get("--cluster-token").ok_or_else(|| {
        usage("--ha-seed needs --cluster-token (the HA servers' --cluster-id value)")
    })?;
    let ic = p.get("--initial-cluster").ok_or_else(|| {
        usage("--ha-seed needs --initial-cluster (the HA servers' id=host:port list)")
    })?;
    let voters: Vec<u64> = parse_initial_cluster(ic)
        .map_err(|e| usage(format!("--initial-cluster: {e}")))?
        .into_keys()
        .collect();
    let targets: Vec<HaSeedTarget> = match (
        p.get("--voter-id"),
        p.get("--data-dir"),
        p.get("--data-dirs"),
    ) {
        (Some(id), Some(dir), None) => vec![HaSeedTarget {
            voter: id
                .parse()
                .map_err(|_e| usage(format!("--voter-id `{id}` is not a voter id")))?,
            data_dir: PathBuf::from(dir),
        }],
        (None, None, Some(list)) => {
            let dirs: Vec<&str> = list.split(',').collect();
            if dirs.len() != voters.len() {
                return Err(usage(
                    "--data-dirs needs one directory per --initial-cluster voter, in id order",
                ));
            }
            voters
                .iter()
                .zip(dirs)
                .map(|(&voter, d)| HaSeedTarget {
                    voter,
                    data_dir: PathBuf::from(d),
                })
                .collect()
        }
        _ => {
            return Err(usage(
                "--ha-seed needs --voter-id N --data-dir DIR (one host) or --data-dirs \
                     D1,D2,… (every voter, in --initial-cluster id order)",
            ));
        }
    };
    let kms = kms_config(p)?;
    let sha = check_encryption(file, kms.as_ref())?;
    let opts = HaSeedOptions {
        cluster_id: fnv1a_64_nonzero(token.as_bytes()),
        voters,
        max_checkpoint_bytes: num(p, "--max-checkpoint-bytes")?
            .unwrap_or(DEFAULT_MAX_CHECKPOINT_BYTES),
        allow_volatile: p.has("--unsafe-allow-volatile"),
        expect_sha256: Some(sha),
    };
    let rep = seed_ha(file, &targets, &opts)?;
    Ok(Done::Seed(Box::new((rep, opts.cluster_id, opts.voters))))
}

/// Prints a [`Done::Seed`].
pub(super) fn print(
    out: &mut dyn Write,
    path: &str,
    (r, cluster_id, voters): &(HaSeedReport, u64, Vec<u64>),
    as_json: bool,
) -> io::Result<()> {
    if as_json {
        let seeded = json::array(r.seeded.iter().map(|t| {
            Obj::new()
                .num("voter", t.voter)
                .str("data_dir", &t.data_dir.display().to_string())
                .finish()
        }));
        let o = Obj::new()
            .bool("ok", true)
            .str("command", "restore")
            .str("mode", "ha-seed")
            .str("path", path)
            .str("sha256", &hex(&r.sha256))
            .str("cluster_id", &format!("{cluster_id:016x}"))
            .raw(
                "voters",
                &json::array(voters.iter().map(ToString::to_string)),
            )
            .str("lineage", &format!("{:016x}", r.lineage))
            .raw("seeded", &seeded)
            .num("head_rev", r.header.head_rev.get())
            .num("key_count", r.header.key_count)
            .num("snapshot_bytes", r.snapshot_bytes);
        return writeln!(out, "{}", o.finish());
    }
    writeln!(out, "seeded    {path}  (sha256 {})", hex(&r.sha256))?;
    writeln!(
        out,
        "cluster   id {cluster_id:016x}  voters {voters:?}  lineage {:016x}",
        r.lineage
    )?;
    for t in &r.seeded {
        writeln!(out, "data dir  {}  voter {}", t.data_dir.display(), t.voter)?;
    }
    writeln!(
        out,
        "state     {} keys, head_rev {}",
        r.header.key_count, r.header.head_rev
    )?;
    writeln!(
        out,
        "next      start each voter with `server --ha-cluster --cluster-id <the same token> \
         --node-id N --initial-cluster …` (its own PKI and KMS flags); the first start \
         checks the seed and consumes it"
    )
}

#[cfg(test)]
mod tests {
    use super::provider_of;

    #[test]
    fn provider_labels_stop_at_the_fifth_colon() {
        assert_eq!(
            provider_of(b"k8s:enc:aescbc:v1:key1:\x00\x01"),
            "k8s:enc:aescbc:v1:key1:"
        );
        assert_eq!(provider_of(b"k8s:enc:kms:v2:p\x00:x"), "k8s:enc:<unparsed>");
        assert_eq!(provider_of(b"k8s:enc:"), "k8s:enc:<unparsed>");
    }
}
