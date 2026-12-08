//! Corruption detection and restore / save safety refusals.

use std::fs;
use std::path::Path;

use ring::digest;
use rk_mvcc_cacher::MvccCacher;
use rk_raft_store_snapshot::{
    CaptureMeta, ErrorKind, RestoreOptions, RestoreTarget, SaveOptions, SourceIdentity, SourceKind,
    VerifyReport, parse_initial_cluster, restore, save_mvcc_snapshot, verify_reader, write_archive,
};
use rk_store_api::{KvEntry, Revision};
use rk_wal::crc32c;

use crate::common::{synthetic, test_dir};

fn archive_of(head: Revision, entries: &[KvEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    let meta = CaptureMeta {
        head_rev: head,
        compacted_rev: Revision(0),
        term: 0,
        applied_index: 0,
        source: SourceKind::Other,
    };
    write_archive(&mut out, entries, &meta, &SourceIdentity::default(), 1).unwrap();
    out
}

fn archive(n: u64) -> Vec<u8> {
    let (head, es) = synthetic(n);
    archive_of(head, &es)
}

fn verify(bytes: &[u8]) -> rk_raft_store_snapshot::Result<VerifyReport> {
    verify_reader(&mut &bytes[..])
}

fn header_len(bytes: &[u8]) -> usize {
    16 + u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize
}

fn reseal_header(bytes: &mut [u8]) {
    let n = header_len(bytes);
    let crc = crc32c(&bytes[..n]);
    bytes[n..n + 4].copy_from_slice(&crc.to_le_bytes());
}

/// An independent encoder of the documented record / trailer layout, used to forge
/// archives whose every checksum is valid but whose content is not.
fn forge(valid: &[u8], records: &[(&KvEntry, Option<u32>)]) -> Vec<u8> {
    let mut out = valid[..header_len(valid) + 4].to_vec();
    for (e, ttl) in records {
        let mut r = vec![b'R'];
        let body = 4 + e.key.len() + 4 + e.value.len() + 8 + 8 + 8 + 1 + 4;
        r.extend_from_slice(&(body as u32).to_le_bytes());
        r.extend_from_slice(&(e.key.len() as u32).to_le_bytes());
        r.extend_from_slice(&e.key);
        r.extend_from_slice(&(e.value.len() as u32).to_le_bytes());
        r.extend_from_slice(&e.value);
        r.extend_from_slice(&e.create_rev.get().to_le_bytes());
        r.extend_from_slice(&e.mod_rev.get().to_le_bytes());
        r.extend_from_slice(&e.version.to_le_bytes());
        r.push(u8::from(ttl.is_some()));
        r.extend_from_slice(&ttl.unwrap_or(0).to_le_bytes());
        let crc = crc32c(&r);
        r.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&r);
    }
    out.push(b'T');
    out.extend_from_slice(&(records.len() as u64).to_le_bytes());
    let sha = digest::digest(&digest::SHA256, &out);
    out.extend_from_slice(sha.as_ref());
    out.extend_from_slice(b"RKSNPEND");
    out
}

fn kind(bytes: &[u8]) -> ErrorKind {
    verify(bytes).unwrap_err().kind()
}

#[test]
fn forge_matches_the_writer_byte_for_byte() {
    // Pins the documented layout: an independent encoder reproduces the writer exactly.
    let (head, es) = synthetic(5);
    let valid = archive_of(head, &es);
    let recs: Vec<_> = es.iter().map(|e| (e, None)).collect();
    assert_eq!(forge(&valid, &recs), valid);
    assert_eq!(&valid[..8], b"\x89RKSNAP\n");
    assert_eq!(&valid[valid.len() - 8..], b"RKSNPEND");
    let r = verify(&valid).unwrap();
    assert_eq!(r.header.key_count, 5);
    assert_eq!(r.file_len, valid.len() as u64);
}

#[test]
fn every_truncation_is_corrupt() {
    let full = archive(6);
    assert!(verify(&full).is_ok());
    for len in 0..full.len() {
        assert_eq!(kind(&full[..len]), ErrorKind::Corrupt, "truncated to {len}");
    }
}

#[test]
fn every_single_byte_flip_is_corrupt() {
    let full = archive(6);
    let hl = header_len(&full);
    for i in 0..full.len() {
        for mask in [0x01u8, 0x80] {
            let mut bad = full.clone();
            bad[i] ^= mask;
            let e = verify(&bad).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Corrupt, "byte {i} ^ {mask:#x}: {e}");
            // Header damage is caught by the header CRC / magic, never misread as a
            // future version.
            if (8..hl).contains(&i) {
                assert!(e.detail().contains("header"), "{e}");
            }
        }
    }
    // Payload damage names the record; trailer damage names the SHA-256 / trailer.
    let mut bad = full.clone();
    bad[hl + 4 + 10] ^= 1;
    assert!(verify(&bad).unwrap_err().detail().contains("record CRC32C"));
    let mut bad = full.clone();
    let n = bad.len();
    bad[n - 20] ^= 1;
    assert!(verify(&bad).unwrap_err().detail().contains("SHA-256"));
}

#[test]
fn magic_version_flags_and_trailing_bytes() {
    let full = archive(3);
    let mut bad = full.clone();
    bad[0] = b'X';
    assert!(verify(&bad).unwrap_err().detail().contains("magic"));
    assert_eq!(
        kind(b"PK\x03\x04 a zip file, not a snapshot"),
        ErrorKind::Corrupt
    );

    let mut future = full.clone();
    future[8..10].copy_from_slice(&2u16.to_le_bytes());
    reseal_header(&mut future);
    assert_eq!(kind(&future), ErrorKind::Unsupported);
    let mut flags = full.clone();
    flags[10..12].copy_from_slice(&1u16.to_le_bytes());
    reseal_header(&mut flags);
    assert_eq!(kind(&flags), ErrorKind::Unsupported);
    let mut zero = full.clone();
    zero[8..10].copy_from_slice(&0u16.to_le_bytes());
    reseal_header(&mut zero);
    assert_eq!(kind(&zero), ErrorKind::Corrupt);

    let mut trailing = full;
    trailing.push(0);
    assert!(
        verify(&trailing)
            .unwrap_err()
            .detail()
            .contains("trailing bytes")
    );
}

#[test]
fn duplicate_out_of_order_and_impossible_records_are_corrupt() {
    let (head, es) = synthetic(2);
    let valid = archive_of(head, &es);
    for recs in [
        [(&es[0], None), (&es[0], None)],
        [(&es[1], None), (&es[0], None)],
    ] {
        let e = verify(&forge(&valid, &recs)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Corrupt);
        assert!(e.detail().contains("out-of-order"), "{e}");
    }
    let future = KvEntry {
        mod_rev: Revision(head.get() + 1),
        ..es[0].clone()
    };
    let e = verify(&forge(&valid, &[(&future, None), (&es[1], None)])).unwrap_err();
    assert!(e.detail().contains("impossible"), "{e}");
    // More records than the header announces, or fewer.
    assert_eq!(
        kind(&forge(
            &valid,
            &[(&es[0], None), (&es[1], None), (&es[1], None)]
        )),
        ErrorKind::Corrupt
    );
    assert_eq!(kind(&forge(&valid, &[(&es[0], None)])), ErrorKind::Corrupt);
    // The writer refuses to produce any of it in the first place.
    let reversed = [es[1].clone(), es[0].clone()];
    let meta = CaptureMeta {
        head_rev: head,
        compacted_rev: Revision(0),
        term: 0,
        applied_index: 0,
        source: SourceKind::Other,
    };
    let e = write_archive(
        &mut Vec::new(),
        &reversed,
        &meta,
        &SourceIdentity::default(),
        1,
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidArgument);
}

fn no_staging_left(parent: &Path) {
    for e in fs::read_dir(parent).unwrap() {
        let name = e.unwrap().file_name().into_string().unwrap();
        assert!(
            !name.contains(".rk-restore-"),
            "leftover staging dir {name}"
        );
        assert!(!name.contains(".tmp-"), "leftover temp file {name}");
    }
}

fn target(node: &str, dir: &Path) -> [RestoreTarget; 1] {
    [RestoreTarget {
        node: node.into(),
        data_dir: dir.to_path_buf(),
    }]
}

#[test]
fn restore_refusals_leave_everything_untouched() {
    let root = test_dir("refuse");
    let snap = root.join("ok.rksnap");
    fs::write(&snap, archive(4)).unwrap();
    let voters = parse_initial_cluster("n1=http://h:1").unwrap();
    let ro = RestoreOptions::default();

    // Non-empty target: refused, contents untouched.
    let busy = root.join("busy");
    fs::create_dir(&busy).unwrap();
    fs::write(busy.join("keep"), b"precious").unwrap();
    let e = restore(&snap, &voters, &target("n1", &busy), &ro).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused);
    assert_eq!(fs::read(busy.join("keep")).unwrap(), b"precious");
    no_staging_left(&root);

    // --force moves it aside (never deletes it).
    let rep = restore(
        &snap,
        &voters,
        &target("n1", &busy),
        &RestoreOptions {
            force: true,
            ..RestoreOptions::default()
        },
    )
    .unwrap();
    let backup = rep.restored[0].replaced.clone().unwrap();
    assert_eq!(fs::read(backup.join("keep")).unwrap(), b"precious");
    assert!(busy.join(rk_raft_store_snapshot::MANIFEST_FILE).is_file());
    assert!(!busy.join("keep").exists());

    // An existing empty directory is fine.
    let empty = root.join("empty");
    fs::create_dir(&empty).unwrap();
    restore(&snap, &voters, &target("n1", &empty), &ro).unwrap();

    // Symlinked target: refused, the link's destination untouched.
    let real = root.join("real");
    fs::create_dir(&real).unwrap();
    let link = root.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let e = restore(&snap, &voters, &target("n1", &link), &ro).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused);
    assert_eq!(fs::read_dir(&real).unwrap().count(), 0);

    // `..` traversal: refused.
    let sneaky = root.join("busy").join("..").join("sneaky");
    let e = restore(&snap, &voters, &target("n1", &sneaky), &ro).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused);
    assert!(!root.join("sneaky").exists());

    // Traversal through a node name (used as a directory name): rejected at parse.
    for bad in ["../evil=http://h:1", "a/b=http://h:1", "..=http://h:1"] {
        let e = parse_initial_cluster(bad).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidArgument, "{bad}");
    }

    // A corrupt archive is refused before any target is created.
    let mut bytes = archive(4);
    let n = bytes.len();
    bytes[n / 2] ^= 0x10;
    let bad = root.join("bad.rksnap");
    fs::write(&bad, bytes).unwrap();
    let fresh = root.join("fresh");
    let e = restore(&bad, &voters, &target("n1", &fresh), &ro).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt);
    assert!(!fresh.exists());
    no_staging_left(&root);
}

#[test]
fn ttl_records_verify_but_restore_refuses_them() {
    let root = test_dir("ttl");
    let (head, es) = synthetic(2);
    let valid = archive_of(head, &es);

    // Positive TTL records verify and restore into a CHECKPOINT_FLAG_TTLS checkpoint.
    let positive = forge(&valid, &[(&es[0], Some(30)), (&es[1], None)]);
    assert!(verify(&positive).is_ok(), "TTL is part of the format");
    let pos_snap = root.join("ttl-pos.rksnap");
    fs::write(&pos_snap, positive).unwrap();
    let voters = parse_initial_cluster("n1=http://h:1").unwrap();
    let pos_dir = root.join("restored-pos");
    restore(
        &pos_snap,
        &voters,
        &target("n1", &pos_dir),
        &RestoreOptions::default(),
    )
    .unwrap();
    assert!(pos_dir.exists());

    // Zero TTL (flag=1, ttl=0) is still refused as Unsupported without touching target.
    let zero = forge(&valid, &[(&es[0], Some(0)), (&es[1], None)]);
    assert!(verify(&zero).is_ok(), "TTL field is part of the format");
    let snap = root.join("ttl-zero.rksnap");
    fs::write(&snap, zero).unwrap();
    let fresh = root.join("fresh");
    let e = restore(
        &snap,
        &voters,
        &target("n1", &fresh),
        &RestoreOptions::default(),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Unsupported);
    assert!(!fresh.exists());
}

#[test]
fn save_refuses_symlinked_or_existing_outputs() {
    let root = test_dir("save-refuse");
    let snap = MvccCacher::new().snapshot();
    let cap = rk_raft_store::StoreCapture {
        snapshot: snap,
        compacted_rev: Revision(0),
        ttls: None,
    };
    let ok = root.join("ok.rksnap");
    save_mvcc_snapshot(&cap, &ok, &SaveOptions::default()).unwrap();
    let e = save_mvcc_snapshot(&cap, &ok, &SaveOptions::default()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused);
    let victim = root.join("victim");
    fs::write(&victim, b"do not clobber").unwrap();
    let link = root.join("link.rksnap");
    std::os::unix::fs::symlink(&victim, &link).unwrap();
    let e = save_mvcc_snapshot(
        &cap,
        &link,
        &SaveOptions {
            overwrite: true,
            ..SaveOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused);
    assert_eq!(fs::read(&victim).unwrap(), b"do not clobber");
    no_staging_left(&root);
    // Snapshot files are private.
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        fs::metadata(&ok).unwrap().permissions().mode() & 0o777,
        0o600
    );
}
