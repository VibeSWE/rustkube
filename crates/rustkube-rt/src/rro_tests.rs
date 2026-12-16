//! Wire protocol, journal backward-compatibility, validation, and supervisor
//! forwarding tests for [`MountSpec::non_recursive_read_only`].

use std::path::PathBuf;

use crate::api::{
    ContainerSpec, ErrorCode, EventKind, Frame, MOUNT_FLAG_NON_RECURSIVE_READ_ONLY,
    MOUNT_FLAG_SOURCE_FD, MountSpec, Request, dec_mounts, decode_frame, enc_mounts, encode_frame,
    is_legacy_mount_table, pre_mount_fixtures as fx,
};
use crate::codec::{Reader, Writer};
use crate::handlers::validate_container_spec;
use crate::ids::{ContainerId, PodUid};
use crate::journal::{Journal, JournalLimits, Record, decode_record};
use crate::launch::Isolation;
use crate::supervise::launch_spec;

fn rt_frame(f: &Frame) -> Frame {
    let mut buf = Vec::new();
    assert!(encode_frame(&mut buf, f), "encode frame");
    decode_frame(&buf).expect("decode frame")
}

fn base_mount(dst: &str, read_only: bool, non_recursive_read_only: bool) -> MountSpec {
    MountSpec {
        source_root: "/var/lib/rk/kubelet/pods/p1/volumes/mnt".into(),
        sub_path: String::new(),
        container_path: dst.into(),
        read_only,
        subpath_symlinks_beneath: false,
        root_identity: Some((10, 42)),
        host_path: false,
        propagation: rk_mount::MountPropagation::None,
        devices: false,
        source_fd: false,
        non_recursive_read_only,
    }
}

fn base_spec(id: &str, mounts: Vec<MountSpec>) -> ContainerSpec {
    ContainerSpec {
        id: Some(ContainerId::new(id).unwrap()),
        pod_uid: Some(PodUid::new("pod-rro").unwrap()),
        name: "c".into(),
        argv: vec!["/bin/true".into()],
        rootfs: "/run/rk/rootfs/c".into(),
        mounts,
        ..ContainerSpec::default()
    }
}

#[test]
fn non_recursive_read_only_wire_roundtrips_across_all_tail_layouts_and_exact_flag_bit() {
    let m_rro = base_mount("/mnt-rro", true, false);
    let m_non_rro = base_mount("/mnt-ro", true, true);
    let mut m_fd_non_rro = base_mount("/hp-ro", true, true);
    m_fd_non_rro.host_path = true;
    m_fd_non_rro.source_fd = true;
    m_fd_non_rro.propagation = rk_mount::MountPropagation::HostToContainer;

    // 1. Plain mount tail (`MOUNTS_WIRE_V1`).
    let mut spec = base_spec(
        "c-v1",
        vec![m_rro.clone(), m_non_rro.clone(), m_fd_non_rro.clone()],
    );
    let req = Frame::Request {
        req_id: 1,
        req: Request::CreateContainer(Box::new(spec.clone())),
    };
    assert_eq!(rt_frame(&req), req);

    // 2. `SPEC_TAIL_WIRE_V2` (`stdin` / `tty`).
    spec.stdin = true;
    spec.tty = true;
    let req = Frame::Request {
        req_id: 2,
        req: Request::CreateContainer(Box::new(spec.clone())),
    };
    assert_eq!(rt_frame(&req), req);

    // 3. `CONTAINER_EXT_WIRE_V2` (`pid_target`).
    spec.pid_target = Some(ContainerId::new("c-target").unwrap());
    spec.cpu_shares = 512;
    let req = Frame::Request {
        req_id: 3,
        req: Request::CreateContainer(Box::new(spec)),
    };
    assert_eq!(rt_frame(&req), req);

    // 4. Exact flags byte: `false` keeps released byte (0), `true` sets bit 6 (0x40),
    // and combined with host_path + HostToContainer + source_fd sets bits 1, 2, 5, 6.
    let flags_byte = |m: &MountSpec| {
        let mut buf = Vec::new();
        enc_mounts(&mut Writer::new(&mut buf), std::slice::from_ref(m));
        assert_eq!(dec_mounts(&mut Reader::new(&buf)).unwrap(), vec![m.clone()]);
        // version (1) + count (4) + 3 strings (4 + len each) + read_only (1)
        let at = 1
            + 4
            + (4 + m.source_root.len())
            + (4 + m.sub_path.len())
            + (4 + m.container_path.len())
            + 1;
        (buf.get(at).copied(), buf, at)
    };
    assert_eq!(flags_byte(&m_rro).0, Some(0), "false keeps released byte");
    assert_eq!(
        flags_byte(&m_non_rro).0,
        Some(MOUNT_FLAG_NON_RECURSIVE_READ_ONLY)
    );
    assert_eq!(
        flags_byte(&m_fd_non_rro).0,
        Some(
            0b10 // host_path (bit 1)
            | (1 << 2) // HostToContainer (bits 2-3 = 1)
            | MOUNT_FLAG_SOURCE_FD
            | MOUNT_FLAG_NON_RECURSIVE_READ_ONLY
        )
    );

    // 5. Never collapsed into legacy untagged `127db85` table when set.
    let unpinned_non_rro = MountSpec {
        root_identity: None,
        ..m_non_rro
    };
    assert!(!is_legacy_mount_table(std::slice::from_ref(
        &unpinned_non_rro
    )));
    assert!(is_legacy_mount_table(&[MountSpec {
        non_recursive_read_only: false,
        ..unpinned_non_rro
    }]));
}

#[test]
fn wire_and_handler_reject_invalid_non_recursive_read_only_combinations() {
    // 1. Wire decode rejects bit 6 when `read_only == false` and rejects bit 7 even when `read_only == true`.
    let m_rw = base_mount("/mnt-rw", false, false);
    let mut buf = Vec::new();
    enc_mounts(&mut Writer::new(&mut buf), std::slice::from_ref(&m_rw));
    let at = 1
        + 4
        + (4 + m_rw.source_root.len())
        + (4 + m_rw.sub_path.len())
        + (4 + m_rw.container_path.len())
        + 1;
    let mut bad_rw = buf.clone();
    *bad_rw.get_mut(at).unwrap() = MOUNT_FLAG_NON_RECURSIVE_READ_ONLY;
    assert!(
        dec_mounts(&mut Reader::new(&bad_rw)).is_err(),
        "bit 6 with read_only=false must fail decode"
    );

    let m_ro = base_mount("/mnt-ro", true, true);
    let mut ro_buf = Vec::new();
    enc_mounts(&mut Writer::new(&mut ro_buf), std::slice::from_ref(&m_ro));
    let ro_at = 1
        + 4
        + (4 + m_ro.source_root.len())
        + (4 + m_ro.sub_path.len())
        + (4 + m_ro.container_path.len())
        + 1;
    let mut bad_bit7 = ro_buf;
    *bad_bit7.get_mut(ro_at).unwrap() = MOUNT_FLAG_NON_RECURSIVE_READ_ONLY | 0x80;
    assert!(
        dec_mounts(&mut Reader::new(&bad_bit7)).is_err(),
        "undefined bit 7 must fail decode"
    );

    // 2. Encoding a forged `MountSpec { read_only: false, non_recursive_read_only: true }`
    // fails closed on wire decode AND in `validate_container_spec`.
    let forged = base_mount("/forged", false, true);
    let spec = base_spec("c-forged", vec![forged]);
    let req = Frame::Request {
        req_id: 9,
        req: Request::CreateContainer(Box::new(spec.clone())),
    };
    let mut wire = Vec::new();
    assert!(encode_frame(&mut wire, &req));
    assert!(
        decode_frame(&wire).is_err(),
        "forged rw + non_recursive_read_only frame must be rejected on decode"
    );

    let (code, msg) = validate_container_spec(&spec, Isolation::Full)
        .expect_err("validate_container_spec must reject rw + non_recursive_read_only");
    assert_eq!(code, ErrorCode::InvalidArgument);
    assert!(msg.contains("non_recursive_read_only"), "{msg}");

    // Valid `read_only: true, non_recursive_read_only: true` passes validation.
    let ok = base_spec("c-ok", vec![base_mount("/ok", true, true)]);
    validate_container_spec(&ok, Isolation::Full).expect("valid non-recursive ro mount");
}

#[test]
fn legacy_journal_fixtures_decode_to_recursive_read_only_and_new_flag_survives_compaction() {
    // 1. Frozen `127db85` event and snapshot records decode with `non_recursive_read_only = false`.
    match decode_record(&fx::unhex(fx::V127_EVENT_ONE)).expect("v127 event") {
        Record::Event(ev) => match ev.kind {
            EventKind::ContainerCreated(spec) => {
                assert_eq!(spec.mounts.len(), 1);
                assert!(spec.mounts[0].read_only);
                assert!(
                    !spec.mounts[0].non_recursive_read_only,
                    "legacy event must default to recursive RO"
                );
            }
            other => panic!("unexpected event: {other:?}"),
        },
        other => panic!("unexpected record: {other:?}"),
    }
    match decode_record(&fx::unhex(fx::V127_SNAPSHOT_ONE)).expect("v127 snapshot") {
        Record::Container(c) => {
            assert_eq!(c.spec.mounts.len(), 1);
            assert!(c.spec.mounts[0].read_only);
            assert!(
                !c.spec.mounts[0].non_recursive_read_only,
                "legacy snapshot must default to recursive RO"
            );
        }
        other => panic!("unexpected record: {other:?}"),
    }

    // 2. Pre-PR4 tagged `MOUNTS_WIRE_V1` record (flags byte = 0b0000_0001, no bit 6):
    // decodes with `non_recursive_read_only == false` (fail-closed recursive RO).
    let mut pre_pr4 = Vec::new();
    {
        let mut w = Writer::new(&mut pre_pr4);
        w.u8(crate::api::MOUNTS_WIRE_V1);
        w.u32(1);
        w.str("/var/lib/rk/kubelet/pods/p/volumes/sec");
        w.str("token");
        w.str("/var/run/secrets/token");
        w.bool(true); // read_only
        w.u8(0b0000_0001); // subpath_symlinks_beneath only; bit 6 absent
        w.opt(Some(&(7u64, 99u64)), |w, (d, i)| {
            w.u64(*d);
            w.u64(*i);
        });
    }
    let decoded = dec_mounts(&mut Reader::new(&pre_pr4)).expect("pre-PR4 tagged mount");
    assert_eq!(decoded.len(), 1);
    assert!(decoded[0].read_only);
    assert!(decoded[0].subpath_symlinks_beneath);
    assert!(
        !decoded[0].non_recursive_read_only,
        "pre-PR4 tagged record must keep recursive RO"
    );

    // 3. Journal append -> reopen -> compact -> reopen preserves both `false` and `true`.
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "rk-rt-rro-journal-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let (mut j, _) = Journal::open(&dir, JournalLimits::default()).expect("open journal");
    let spec = base_spec(
        "c-j",
        vec![
            base_mount("/rro", true, false),
            base_mount("/ro", true, true),
        ],
    );
    j.append(EventKind::ContainerCreated(Box::new(spec.clone())), 1)
        .expect("append");
    drop(j);

    let (mut j2, _) = Journal::open(&dir, JournalLimits::default()).expect("replay");
    let c = j2
        .state()
        .containers
        .get(&ContainerId::new("c-j").unwrap())
        .expect("replayed container");
    assert_eq!(c.spec.mounts, spec.mounts);

    j2.compact().expect("compact");
    drop(j2);

    let (j3, _) = Journal::open(&dir, JournalLimits::default()).expect("replay compacted");
    let c2 = j3
        .state()
        .containers
        .get(&ContainerId::new("c-j").unwrap())
        .expect("compacted container");
    assert_eq!(c2.spec.mounts, spec.mounts);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn supervise_launch_spec_forwards_non_recursive_read_only() {
    let id = ContainerId::new("c-sup").unwrap();
    let spec = base_spec(
        "c-sup",
        vec![
            base_mount("/mnt-rro", true, false),
            base_mount("/mnt-ro", true, true),
            base_mount("/mnt-rw", false, false),
        ],
    );
    let ls = launch_spec(&spec, id, Isolation::Full, None, None);
    let got: Vec<(PathBuf, bool, bool)> = ls
        .mounts
        .iter()
        .map(|m| {
            (
                m.container_path.clone(),
                m.read_only,
                m.non_recursive_read_only,
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            (PathBuf::from("/mnt-rro"), true, false),
            (PathBuf::from("/mnt-ro"), true, true),
            (PathBuf::from("/mnt-rw"), false, false),
        ]
    );
}
