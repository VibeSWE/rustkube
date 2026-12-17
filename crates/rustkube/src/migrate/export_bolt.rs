//! Etcd v3 snapshot writer (re-exported from [`rk_raft_store_snapshot::etcd_bolt`]).

pub use rk_raft_store_snapshot::etcd_bolt::{
    EtcdSnapshotStats, ExportKv, ExportLease, PAGE_SIZE, SHA_TRAILER_LEN, encode_lease,
    encode_mvcc_kv, encode_rev_key,
};

use super::{Error, ErrorKind};

/// Encodes `kvs` with `head_rev` and `compacted_rev` into a complete etcd v3
/// bbolt snapshot followed by its 32-byte SHA-256 trailer.
pub fn write_etcd_snapshot(
    kvs: &[ExportKv],
    leases: &[ExportLease],
    head_rev: u64,
    compacted_rev: u64,
) -> Result<(Vec<u8>, EtcdSnapshotStats), Error> {
    rk_raft_store_snapshot::etcd_bolt::write_etcd_snapshot(kvs, leases, head_rev, compacted_rev)
        .map_err(|e| Error::new(ErrorKind::Io, e.to_string()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use std::collections::BTreeMap;

    use super::*;
    use crate::migrate::bolt;

    #[test]
    fn round_trips_shared_revs_large_overflow_values_and_multilevel_btree() {
        let mut kvs = Vec::new();
        // Multiple keys sharing the same mod_rev (batch_txn), plus 200+ keys to
        // force multi-level branch pages and a 12 KiB overflow value.
        for i in 0u64..220 {
            let rev = 1_000_000_000_001 + (i / 3);
            let value = if i == 42 {
                vec![b'X'; 12 * 1024 + 17]
            } else {
                format!("payload-{i:04}").into_bytes()
            };
            kvs.push(ExportKv {
                key: format!("/registry/configmaps/default/cm-{i:04}").into_bytes(),
                value,
                create_rev: rev,
                mod_rev: rev,
                version: (i % 5) + 1,
                lease: 0,
            });
        }
        let head = 1_000_000_000_500;
        let (bytes, stats) = write_etcd_snapshot(&kvs, &[], head, 1_000_000_000_010).unwrap();
        assert_eq!(stats.db_bytes % PAGE_SIZE, 0);
        assert_eq!(stats.total_bytes, stats.db_bytes + SHA_TRAILER_LEN);
        assert_eq!(stats.head_rev, head);
        assert_eq!(stats.key_count, 220);

        let src = bolt::read_etcd(&bytes).unwrap();
        assert_eq!(src.head_rev, head);
        assert_eq!(src.kvs.len(), 220);
        for kv in &kvs {
            let found = src.kvs.iter().find(|s| s.key == kv.key).unwrap();
            assert_eq!(found.value, kv.value);
            assert_eq!(found.create_rev, kv.create_rev);
            assert_eq!(found.mod_rev, kv.mod_rev);
            assert_eq!(found.version, kv.version);
            assert_eq!(found.lease, 0);
        }
    }

    #[test]
    fn empty_keyspace_encodes_and_verifies() {
        let (bytes, stats) = write_etcd_snapshot(&[], &[], 1_000_000_000_010, 0).unwrap();
        assert_eq!(stats.key_count, 0);
        assert_eq!(stats.head_rev, 1_000_000_000_010);
        let src = bolt::read_etcd(&bytes).unwrap();
        assert!(src.kvs.is_empty());
        assert_eq!(src.head_rev, 1_000_000_000_010);
    }

    #[test]
    fn rejects_duplicate_keys() {
        let kv = ExportKv {
            key: b"/registry/configmaps/default/dup".to_vec(),
            value: b"a".to_vec(),
            create_rev: 10,
            mod_rev: 10,
            version: 1,
            lease: 0,
        };
        let err = write_etcd_snapshot(&[kv.clone(), kv], &[], 10, 0).unwrap_err();
        assert!(err.to_string().contains("duplicate"), "{err}");
    }

    /// F-047: leased keys round-trip with their `lease` bucket; a key bound
    /// to a lease that is not written is refused.
    #[test]
    fn leases_round_trip_and_unknown_leases_are_refused() {
        let ev = ExportKv {
            key: b"/registry/events/default/ev1".to_vec(),
            value: b"ev".to_vec(),
            create_rev: 10,
            mod_rev: 10,
            version: 1,
            lease: 0x1234_5678_0001,
        };
        let cm = ExportKv {
            key: b"/registry/configmaps/default/cm".to_vec(),
            value: b"cm".to_vec(),
            create_rev: 11,
            mod_rev: 11,
            version: 1,
            lease: 0,
        };
        let lease = ExportLease {
            id: 0x1234_5678_0001,
            ttl_secs: 3600,
        };
        let (bytes, _) = write_etcd_snapshot(&[ev.clone(), cm], &[lease], 11, 0).unwrap();
        let src = bolt::read_etcd(&bytes).unwrap();
        let got = src.kvs.iter().find(|k| k.key == ev.key).unwrap();
        assert_eq!(got.lease, 0x1234_5678_0001);
        let leases = bolt::read_etcd_leases(&bytes).unwrap();
        assert_eq!(leases, BTreeMap::from([(0x1234_5678_0001, 3600)]));
        let (plain, _) = write_etcd_snapshot(&[], &[], 11, 0).unwrap();
        assert!(bolt::read_etcd_leases(&plain).unwrap().is_empty());

        let err = write_etcd_snapshot(std::slice::from_ref(&ev), &[], 11, 0).unwrap_err();
        assert!(err.to_string().contains("unknown lease"), "{err}");
        let zero = ExportLease {
            id: lease.id,
            ttl_secs: 0,
        };
        assert!(write_etcd_snapshot(&[ev], &[zero], 11, 0).is_err());
    }
}
