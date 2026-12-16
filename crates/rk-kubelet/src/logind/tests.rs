use std::collections::VecDeque;
use std::io::{IoSlice, Read as _, Write as _};
use std::mem::MaybeUninit;
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;

use super::dbus::{ERROR, Field, METHOD_CALL, METHOD_RETURN, decode, encode, frame_len, uid_hex};
use super::*;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

// Captured from a real system bus (dbus-broker + systemd-logind 25x):
// `Properties.Get(Manager, InhibitDelayMaxUSec)` (15 s), `AddMatch`
// (empty `SIGNATURE` field), `GetConnectionUnixUser(logind)` (0) and a
// `NameHasNoOwner` error.
const GET: &str = "6c02010110000000e6b5010035000000050175000200000006017300090000003a312e31363237353000000000000000080167000176000007017300040000003a312e38000000000174000000000000c0e1e40000000000";
const ADD_MATCH: &str = "6c02010100000000ffffffff46000000050175000400000007017300140000006f72672e667265656465736b746f702e444275730000000006017300090000003a312e313632373530000000000000000801670000000000";
const UID: &str = "6c02010104000000ffffffff47000000050175000500000007017300140000006f72672e667265656465736b746f702e444275730000000006017300090000003a312e31363237353000000000000000080167000175000000000000";
const ERR: &str = "6c03010122000000ffffffff7a000000050175000600000007017300140000006f72672e667265656465736b746f702e444275730000000004017300290000006f72672e667265656465736b746f702e444275732e4572726f722e4e616d654861734e6f4f776e657200000000000000080167000173000006017300090000003a312e313632373530000000000000001d00000054686520636f6e6e656374696f6e20646f6573206e6f7420657869737400";
// What a reference encoder (validated against that bus) produces.
const HELLO_CALL: &str = "6c01000100000000010000006d00000001016f00150000002f6f72672f667265656465736b746f702f4442757300000002017300140000006f72672e667265656465736b746f702e4442757300000000030173000500000048656c6c6f00000006017300140000006f72672e667265656465736b746f702e4442757300000000";
const INHIBIT_CALL: &str = "6c01000132000000070000008200000001016f00170000002f6f72672f667265656465736b746f702f6c6f67696e3100020173001e0000006f72672e667265656465736b746f702e6c6f67696e312e4d616e6167657200000301730007000000496e68696269740006017300160000006f72672e667265656465736b746f702e6c6f67696e310000080167000473737373000000000000000800000073687574646f776e0000000008000000727573746b7562650000000003000000776879000500000064656c617900";

fn call_fields<'a>(
    dest: &'a str,
    path: &'a str,
    iface: &'a str,
    member: &'a str,
) -> [Field<'a>; 4] {
    [
        Field::Path(path),
        Field::Interface(iface),
        Field::Member(member),
        Field::Destination(dest),
    ]
}

#[test]
fn method_calls_encode_byte_identically_to_the_reference() {
    let hello = encode(
        METHOD_CALL,
        1,
        &call_fields(BUS, BUS_PATH, BUS, "Hello"),
        &[],
    );
    assert_eq!(hello, unhex(HELLO_CALL));
    let args = [
        Arg::Str("shutdown"),
        Arg::Str("rustkube"),
        Arg::Str("why"),
        Arg::Str("delay"),
    ];
    let inhibit = encode(
        METHOD_CALL,
        7,
        &call_fields(LOGIN1, LOGIN1_PATH, MANAGER, "Inhibit"),
        &args,
    );
    assert_eq!(inhibit, unhex(INHIBIT_CALL));
}

#[test]
fn real_bus_replies_decode() {
    let get = unhex(GET);
    assert_eq!(frame_len(&get).expect("len"), Some(get.len()));
    assert_eq!(frame_len(&get[..get.len() - 1]).expect("len"), None);
    assert_eq!(frame_len(&get[..10]).expect("len"), None);
    let m = decode(&get).expect("get");
    assert_eq!((m.kind, m.reply_serial), (METHOD_RETURN, Some(2)));
    assert_eq!(m.sender, ":1.8");
    assert_eq!(m.signature, "v");
    assert_eq!(m.variant_u64().expect("t"), 15_000_000);

    let m = decode(&unhex(ADD_MATCH)).expect("addmatch");
    assert_eq!((m.kind, m.reply_serial), (METHOD_RETURN, Some(4)));
    assert_eq!(m.signature, "");
    assert!(m.body.is_empty());

    let m = decode(&unhex(UID)).expect("uid");
    assert_eq!(m.reply_serial, Some(5));
    assert_eq!(m.first_u32().expect("u"), 0);

    let m = decode(&unhex(ERR)).expect("err");
    assert_eq!((m.kind, m.reply_serial), (ERROR, Some(6)));
    assert_eq!(
        m.error_text(),
        "org.freedesktop.DBus.Error.NameHasNoOwner: The connection does not exist"
    );
}

fn signal(sender: &str, v: bool) -> Vec<u8> {
    encode(
        SIGNAL,
        9,
        &[
            Field::Path(LOGIN1_PATH),
            Field::Interface(MANAGER),
            Field::Member("PrepareForShutdown"),
            Field::Sender(sender),
        ],
        &[Arg::Bool(v)],
    )
}

#[test]
fn only_logind_prepare_for_shutdown_counts() {
    let m = decode(&signal(":1.8", true)).expect("signal");
    assert_eq!(prepare_for_shutdown(&m), Some(true));
    let m = decode(&signal(":1.8", false)).expect("signal");
    assert_eq!(prepare_for_shutdown(&m), Some(false));
    let other = encode(
        SIGNAL,
        3,
        &[
            Field::Path(LOGIN1_PATH),
            Field::Interface(MANAGER),
            Field::Member("PrepareForSleep"),
        ],
        &[Arg::Bool(true)],
    );
    assert_eq!(prepare_for_shutdown(&decode(&other).expect("d")), None);
    // logind's own PrepareForSleep is a sleep announcement.
    let sleep = encode(
        SIGNAL,
        4,
        &[
            Field::Path(LOGIN1_PATH),
            Field::Interface(MANAGER),
            Field::Member("PrepareForSleep"),
        ],
        &[Arg::Bool(true)],
    );
    let sleep = decode(&sleep).expect("sleep");
    assert_eq!(prepare_for_sleep(&sleep), Some(true));
    assert_eq!(host_event(&sleep), Some(HostEvent::Sleep(true)));
    let m = decode(&signal(":1.8", true)).expect("signal");
    assert_eq!(host_event(&m), Some(HostEvent::Shutdown(true)));
    assert_eq!(prepare_for_sleep(&m), None);
}

#[test]
fn bus_address_and_dropin() {
    assert_eq!(
        parse_bus_address("unix:path=/run/x/bus,guid=1;tcp:host=h"),
        Some(PathBuf::from("/run/x/bus"))
    );
    assert_eq!(parse_bus_address("tcp:host=h"), None);
    let dir = std::env::temp_dir().join(format!("rk-logind-dropin-{}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    assert!(write_dropin(&dir, Duration::from_secs(35)).expect("write"));
    assert!(!write_dropin(&dir, Duration::from_secs(35)).expect("again"));
    let text = std::fs::read_to_string(dir.join(DROPIN_NAME)).expect("read");
    assert!(text.contains("[Login]\nInhibitDelayMaxSec=35\n"), "{text}");
    assert!(write_dropin(&dir, Duration::from_secs(40)).expect("changed"));
    std::fs::remove_dir_all(&dir).expect("cleanup");
    // F-181: the reserve covers the post-drain teardown and runtime stop,
    // not only the drain's slack.
    assert_eq!(STOP_RESERVE, Duration::from_secs(55));
    assert_eq!(
        LogindOptions::for_budget(Duration::from_secs(30)).delay,
        Duration::from_secs(85)
    );
}

/// The bus side of a socketpair: answers the client's handshake and
/// calls through `reply`.
struct FakeBus {
    conn: Conn,
}

impl FakeBus {
    fn accept(sock: UnixStream) -> Self {
        sock.set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        let mut conn = Conn {
            sock,
            buf: Vec::new(),
            fds: VecDeque::new(),
            serial: 0,
            pending: VecDeque::new(),
        };
        let auth = conn.line().expect("auth");
        assert_eq!(
            auth,
            format!(
                "\0AUTH EXTERNAL {}",
                uid_hex(rustix::process::geteuid().as_raw())
            )
        );
        conn.send_line("OK 0123456789abcdef").expect("ok");
        assert_eq!(conn.line().expect("fd"), "NEGOTIATE_UNIX_FD");
        conn.send_line("AGREE_UNIX_FD").expect("agree");
        assert_eq!(conn.line().expect("begin"), "BEGIN");
        Self { conn }
    }

    /// The client's next call (it numbers its calls 1, 2, 3, …).
    fn expect_call(&mut self, member: &str) -> Message {
        let m = self.conn.read_frame().expect("call");
        assert_eq!((m.kind, m.member.as_str()), (METHOD_CALL, member));
        m
    }

    fn send(&mut self, bytes: &[u8], fd: Option<&UnixStream>) {
        match fd {
            None => (&self.conn.sock).write_all(bytes).expect("send"),
            Some(f) => {
                let fds = [f.as_fd()];
                let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
                let mut anc = rustix::net::SendAncillaryBuffer::new(&mut space);
                assert!(anc.push(rustix::net::SendAncillaryMessage::ScmRights(&fds)));
                let n = rustix::net::sendmsg(
                    &self.conn.sock,
                    &[IoSlice::new(bytes)],
                    &mut anc,
                    rustix::net::SendFlags::empty(),
                )
                .expect("sendmsg");
                assert_eq!(n, bytes.len());
            }
        }
    }

    fn reply(&mut self, serial: u32, args: &[Arg<'_>], fds: u32) -> Vec<u8> {
        let mut fields = vec![Field::ReplySerial(serial), Field::Sender(BUS)];
        if fds > 0 {
            fields.push(Field::UnixFds(fds));
        }
        encode(METHOD_RETURN, 1000 + serial, &fields, args)
    }
}

#[test]
fn handshake_inhibit_and_root_only_signals_over_a_fake_bus() {
    let (client, server) = UnixStream::pair().expect("pair");
    let (lock_keep, lock_peer) = UnixStream::pair().expect("lock pair");
    let bus = std::thread::spawn(move || {
        let mut bus = FakeBus::accept(server);
        // Hello (serial 1): a NameAcquired signal arrives first.
        bus.expect_call("Hello");
        let name_acquired = encode(
            SIGNAL,
            1,
            &[
                Field::Path(BUS_PATH),
                Field::Interface(BUS),
                Field::Member("NameAcquired"),
            ],
            &[Arg::Str(":1.42")],
        );
        bus.send(&name_acquired, None);
        let hello = bus.reply(1, &[Arg::Str(":1.42")], 0);
        bus.send(&hello, None);
        // Inhibit (serial 2): the lock fd travels as SCM_RIGHTS.
        let m = bus.expect_call("Inhibit");
        assert_eq!(m.signature, "ssss");
        let r = bus.reply(2, &[Arg::U32(0)], 1);
        bus.send(&r, Some(&lock_peer));
        // A non-root sender's signal is ignored, logind's (root) is not.
        bus.send(&signal(":1.66", true), None);
        let m = bus.expect_call("GetConnectionUnixUser");
        assert_eq!(m.signature, "s");
        let r = bus.reply(3, &[Arg::U32(1000)], 0);
        bus.send(&r, None);
        bus.send(&signal(":1.8", true), None);
        bus.expect_call("GetConnectionUnixUser");
        let r = bus.reply(4, &[Arg::U32(0)], 0);
        bus.send(&r, None);
        // Cached: no second lookup for logind.
        bus.send(&signal(":1.8", false), None);
        bus
    });
    let mut c = Conn::handshake(client).expect("handshake");
    let fd = take_lock(&mut c, "shutdown", "rustkube", "why").expect("inhibit");
    // The received fd is the peer of `lock_keep`.
    let mut via = UnixStream::from(fd);
    via.write_all(b"x").expect("write lock fd");
    let mut got = [0_u8; 1];
    (&lock_keep).read_exact(&mut got).expect("read");
    assert_eq!(&got, b"x");
    let (tx, mut rx) = mpsc::channel(4);
    let watcher = std::thread::spawn(move || watch(c, &tx));
    assert_eq!(rx.blocking_recv(), Some(HostEvent::Shutdown(true)));
    assert_eq!(rx.blocking_recv(), Some(HostEvent::Shutdown(false)));
    drop(rx);
    let bus = bus.join().expect("bus");
    drop(bus);
    watcher.join().expect("watcher");
}

#[test]
fn detects_vendor_and_admin_inhibit_delay_overrides() {
    assert_eq!(
        parse_inhibit_delay_max_sec(
            "# comment\n[Other]\nInhibitDelayMaxSec=99\n[Login]\n; ignored\nInhibitDelayMaxSec=30\n"
        ),
        Some("30".to_owned())
    );
    assert_eq!(
        parse_inhibit_delay_max_sec("[Login]\nInhibitDelayMaxSec=30\nInhibitDelayMaxSec=\n"),
        None
    );

    let root = std::env::temp_dir().join(format!("rk-logind-override-{}", std::process::id()));
    if root.exists() {
        std::fs::remove_dir_all(&root).expect("clean stale dir");
    }
    let etc = root.join("etc");
    let usr = root.join("usr");
    std::fs::create_dir_all(&etc).expect("mkdir etc");
    std::fs::create_dir_all(&usr).expect("mkdir usr");

    // 1. Ubuntu 24.04 vendor drop-in sorting lexically after 99-rustkube.conf.
    let dropin = etc.join(DROPIN_NAME);
    std::fs::write(&dropin, dropin_contents(Duration::from_secs(85))).expect("write 99");
    let vendor = usr.join("unattended-upgrades-logind-maxdelay.conf");
    std::fs::write(&vendor, "[Login]\nInhibitDelayMaxSec=30\n").expect("write vendor");

    let msg = format_not_applied_warning(
        Duration::from_secs(85),
        Duration::from_secs(30),
        &dropin,
        &etc,
        &[usr.as_path()],
    );
    assert!(
        msg.contains("vendor drop-in")
            && msg.contains("unattended-upgrades-logind-maxdelay.conf")
            && msg.contains("InhibitDelayMaxSec=30")
            && msg.contains("sorts lexically after 99-rustkube.conf")
            && msg.contains("zz-rustkube.conf"),
        "{msg}"
    );

    // 2. Shadowing the vendor drop-in with an empty/comment-only same-named
    //    file in /etc hides the vendor override (systemd same-name precedence).
    let shadow = etc.join("unattended-upgrades-logind-maxdelay.conf");
    std::fs::write(&shadow, "# shadowed by admin\n").expect("write shadow");
    let msg = format_not_applied_warning(
        Duration::from_secs(85),
        Duration::from_secs(30),
        &dropin,
        &etc,
        &[usr.as_path()],
    );
    assert!(
        !msg.contains("unattended-upgrades-logind-maxdelay.conf"),
        "same-named /etc shadow must hide vendor file: {msg}"
    );

    // 3. Explicit administrator drop-in in /etc sorting after 99-rustkube.conf
    //    is identified as an administrator override and respected.
    let admin = etc.join("zz-site-policy.conf");
    std::fs::write(&admin, "[Login]\nInhibitDelayMaxSec=45\n").expect("write admin");
    let msg = format_not_applied_warning(
        Duration::from_secs(85),
        Duration::from_secs(45),
        &dropin,
        &etc,
        &[usr.as_path()],
    );
    assert!(
        msg.contains("administrator drop-in")
            && msg.contains("zz-site-policy.conf")
            && msg.contains("InhibitDelayMaxSec=45")
            && msg.contains("respected"),
        "{msg}"
    );

    std::fs::remove_dir_all(&root).expect("cleanup");
}
