//! Property tests: arbitrary keyspaces round-trip exactly; arbitrary damage is detected.

use bytes::Bytes;
use proptest::prelude::*;
use rk_raft_store_snapshot::{
    CaptureMeta, ErrorKind, SnapshotReader, SourceIdentity, SourceKind, write_archive,
};
use rk_store_api::{INITIAL_REVISION, KvEntry, Revision};

fn keyspace() -> impl Strategy<Value = (Revision, Vec<KvEntry>)> {
    prop::collection::btree_map(
        prop::collection::vec(any::<u8>(), 0..24),
        (
            prop::collection::vec(any::<u8>(), 0..64),
            1u64..1000,
            0u64..1000,
            1u64..50,
        ),
        0..24,
    )
    .prop_map(|m| {
        let entries: Vec<KvEntry> = m
            .into_iter()
            .map(|(k, (v, c, d, ver))| KvEntry {
                key: Bytes::from(k),
                value: Bytes::from(v),
                create_rev: Revision(INITIAL_REVISION + c),
                mod_rev: Revision(INITIAL_REVISION + c + d),
                version: ver,
            })
            .collect();
        (Revision(INITIAL_REVISION + 2000), entries)
    })
}

fn encode(head: Revision, es: &[KvEntry]) -> Vec<u8> {
    let meta = CaptureMeta {
        head_rev: head,
        compacted_rev: Revision(INITIAL_REVISION + 1),
        term: 3,
        applied_index: 9,
        source: SourceKind::Other,
    };
    let mut out = Vec::new();
    write_archive(&mut out, es, &meta, &SourceIdentity::default(), 42).unwrap();
    out
}

fn decode(bytes: &[u8]) -> rk_raft_store_snapshot::Result<Vec<KvEntry>> {
    let mut inp = bytes;
    let mut r = SnapshotReader::open(&mut inp)?;
    let mut out = Vec::new();
    while let Some(rec) = r.next_record()? {
        assert_eq!(rec.ttl_secs, None);
        out.push(rec.entry);
    }
    Ok(out)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 96, ..ProptestConfig::default() })]

    #[test]
    fn archives_round_trip_exactly((head, es) in keyspace()) {
        let raw = encode(head, &es);
        prop_assert_eq!(decode(&raw).unwrap(), es.clone());
        // Deterministic: same input, same bytes.
        prop_assert_eq!(encode(head, &es), raw);
    }

    #[test]
    fn any_damage_is_detected((head, es) in keyspace(), at in any::<prop::sample::Index>(), bit in 0u8..8) {
        let raw = encode(head, &es);
        let i = at.index(raw.len());
        let mut bad = raw.clone();
        bad[i] ^= 1 << bit;
        prop_assert_eq!(decode(&bad).unwrap_err().kind(), ErrorKind::Corrupt);
        prop_assert_eq!(decode(&raw[..i]).unwrap_err().kind(), ErrorKind::Corrupt);
    }

    #[test]
    fn arbitrary_bytes_never_panic(raw in prop::collection::vec(any::<u8>(), 0..512)) {
        drop(decode(&raw));
    }
}
