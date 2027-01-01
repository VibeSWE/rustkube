//! Node log queries over the real HTTPS server, with a scripted `journalctl`.

use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;
use std::time::{Duration, Instant};

use http::{Method, StatusCode};
use rk_kubelet_streaming::{NodeLogQuery, ServerLimits};

use super::TestRig;

/// Echoes its arguments; `slow` writes one line and hangs, `big` never stops writing.
const JOURNALCTL: &str = r#"#!/bin/sh
case "$*" in
  --field=_SYSTEMD_UNIT) printf 'init.scope\nkubelet.service\nslow.service\nbig.service\n' ;;
  *--unit=slow*) echo $$ > "${0%/*}/pid"; echo started; exec /bin/sleep 60 ;;
  *--unit=big*) while :; do echo 123456789; done ;;
  *) printf '%s\n' "$@"; echo "home=$HOME" >&2 ;;
esac
"#;

struct Rig {
    dir: tempfile::TempDir,
    rig: TestRig,
}

impl Rig {
    async fn start(configure: impl FnOnce(NodeLogQuery) -> NodeLogQuery) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let journalctl = dir.path().join("journalctl");
        std::fs::write(&journalctl, JOURNALCTL).unwrap();
        std::fs::set_permissions(&journalctl, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::create_dir(dir.path().join("log")).unwrap();
        let cfg = configure(NodeLogQuery::new(journalctl, dir.path().join("log")));
        let rig =
            TestRig::start_configured(ServerLimits::default(), |s| s.with_node_log_query(cfg))
                .await;
        Self { dir, rig }
    }

    async fn get(&self, uri: &str) -> (u16, String) {
        let client = Some(&self.rig.pki.log_only_client);
        let (status, _, body) = self.rig.request(client, Method::GET, uri, None).await;
        (status.as_u16(), String::from_utf8_lossy(&body).into_owned())
    }
}

fn ok(body: &str) -> (u16, String) {
    (200, body.to_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn node_logs_are_off_by_default() {
    let rig = TestRig::start(ServerLimits::default()).await;
    for uri in ["/logs/", "/logs/?query=kubelet", "/logs/?query=/etc/passwd"] {
        let (status, _, body) = rig
            .request(Some(&rig.pki.log_only_client), Method::GET, uri, None)
            .await;
        assert_eq!(
            (status, &body[..]),
            (StatusCode::OK, &b"logs\n"[..]),
            "{uri}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn node_log_queries_need_nodes_log_and_get() {
    let r = Rig::start(|c| c).await;
    let (rig, uri) = (&r.rig, "/logs/?query=kubelet");
    for (client, method, want) in [
        (Some(&rig.pki.log_only_client), Method::GET, StatusCode::OK),
        (Some(&rig.pki.admin_client), Method::GET, StatusCode::OK),
        (
            Some(&rig.pki.proxy_get_client),
            Method::GET,
            StatusCode::FORBIDDEN,
        ),
        (
            Some(&rig.pki.nobody_client),
            Method::GET,
            StatusCode::FORBIDDEN,
        ),
        (None, Method::GET, StatusCode::UNAUTHORIZED),
        (
            Some(&rig.pki.admin_client),
            Method::POST,
            StatusCode::METHOD_NOT_ALLOWED,
        ),
    ] {
        let (status, _, _) = rig.request(client, method.clone(), uri, None).await;
        assert_eq!(status, want, "{method}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn services_are_read_from_the_journal() {
    let r = Rig::start(|c| c).await;
    // stderr is part of the answer, and nothing of the kubelet's environment is passed on.
    assert_eq!(
        r.get("/logs/?query=kubelet&tailLines=3&boot=0&pattern=a%20b%3B%24(id)")
            .await,
        ok(
            "--utc\n--no-pager\n--output=short-precise\n--pager-end\n--lines=3\n--unit=kubelet\n--grep=a b;$(id)\n--boot=0\nhome=\n"
        )
    );
    let (status, body) = r.get("/logs/?query=kubelet&pattern=%5B").await;
    assert_eq!(status, 406);
    assert!(body.contains("pattern: Invalid value"), "{body}");
    for (suffix, args) in [
        ("", "--unit=kubelet"),
        ("&boot=0", "--unit=kubelet\n--boot=0"),
        (
            "&sinceTime=2026-01-01T00:00:00Z",
            "--since=@1767225600\n--unit=kubelet",
        ),
    ] {
        let want = format!("--utc\n--no-pager\n--output=short-precise\n{args}\nhome=\n");
        assert_eq!(
            r.get(&format!("/logs/?query=kubelet{suffix}")).await,
            ok(&want)
        );
    }
    assert_eq!(r.get("/logs/?query").await.0, 400);
    assert_eq!(r.get("/logs/?query=").await.0, 400);
    assert_eq!(r.get("/logs/?query=kubelet&sinceTime=invalid").await.0, 400);
    assert_eq!(r.get("/logs/?query=kubelet;id").await.0, 406);
    assert_eq!(r.get("/logs/x?query=kubelet").await.0, 406);
    assert_eq!(r.get("/logs/").await, ok("logs\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn files_are_confined_to_the_log_directory() {
    let r = Rig::start(|c| c).await;
    let log = r.dir.path().join("log");
    std::fs::write(r.dir.path().join("secret"), "secret").unwrap();
    std::fs::write(log.join("a.log"), "a").unwrap();
    std::fs::create_dir(log.join("b")).unwrap();
    std::fs::write(log.join("b/b.log"), "b").unwrap();
    symlink("a.log", log.join("inside")).unwrap();
    symlink("../secret", log.join("outside")).unwrap();
    symlink(r.dir.path().join("secret"), log.join("absolute")).unwrap();
    symlink("..", log.join("up")).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        log.join("fifo"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR,
        0,
    )
    .unwrap();

    // By path, and by a service name journald does not know.
    for (uri, body) in [
        ("/logs/?query=/a.log", "a"),
        ("/logs/?query=b%5Cb.log", "b"),
        ("/logs/b/b.log", "b"),
        ("/logs/?query=a.log", "a"),
        ("/logs/?query=a", "a"),
        ("/logs/?query=b", "b"),
        ("/logs/?query=a&query=b", "ab"),
        ("/logs/?query=inside", "a"),
        ("/logs/?query=none", "\nlog not found for none\n"),
    ] {
        assert_eq!(r.get(uri).await, ok(body), "{uri}");
    }
    let (status, body) = r.get("/logs/?query=a&tailLines=1").await;
    assert_eq!(status, 200);
    assert!(body.contains("try without specifying options"), "{body}");

    for uri in [
        "/logs/?query=/../secret",
        "/logs/?query=/b/../../secret",
        "/logs/?query=/outside",
        "/logs/?query=/absolute",
        "/logs/?query=/up/secret",
        "/logs/?query=/fifo",
        "/logs/?query=/b",
        "/logs/?query=/",
        "/logs/?query=/none",
        "/logs/outside",
    ] {
        assert_eq!(r.get(uri).await.0, 406, "{uri}");
    }
    assert_eq!(r.get("/logs/none").await.0, 404);
    for uri in [
        "/logs/?query=..",
        "/logs/?query=outside",
        "/logs/?query=fifo",
    ] {
        let (status, body) = r.get(uri).await;
        assert_eq!(status, 200, "{uri}");
        assert!(
            body.starts_with("\nerror getting log for "),
            "{uri}: {body}"
        );
    }
}

async fn wait_until_gone(dir: &Path) {
    let pid = std::fs::read_to_string(dir.join("pid")).unwrap();
    let start = Instant::now();
    while Path::new("/proc").join(pid.trim()).exists() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "journalctl survived"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn output_and_time_are_bounded() {
    let r = Rig::start(|c| c.with_bounds(Duration::from_secs(2), 25, 1)).await;
    assert_eq!(
        r.get("/logs/?query=big").await,
        ok("123456789\n123456789\n12345\nerror: output truncated at 25 bytes\n")
    );
    let slow = r.get("/logs/?query=slow");
    let refused = async {
        while !r.dir.path().join("pid").exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        r.get("/logs/?query=kubelet").await.0
    };
    let (slow, refused) = tokio::join!(slow, refused);
    assert_eq!(slow, ok("started\n\nerror: output stopped after 2s\n"));
    assert_eq!(refused, 503);
    wait_until_gone(r.dir.path()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn journalctl_dies_with_its_client() {
    use http_body_util::BodyExt as _;
    let r = Rig::start(|c| c).await;
    let (mut sender, task) = r.rig.connect(Some(&r.rig.pki.log_only_client)).await;
    let req = http::Request::get("/logs/?query=slow")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .unwrap();
    let mut body = sender.send_request(req).await.unwrap().into_body();
    let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(&first[..], b"started\n");
    drop((sender, body));
    task.abort();
    wait_until_gone(r.dir.path()).await;
}

/// A private journal, never the host log. Run explicitly on Linux with systemd-journal-remote.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires systemd-journal-remote and journalctl"]
async fn linux_journal_current_boot_and_since_time() {
    use std::fmt::Write as _;
    use std::process::Command;

    let r = Rig::start(|cfg| cfg).await;
    let dir = r.dir.path();
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .unwrap()
        .trim()
        .replace('-', "");
    let mut export = String::new();
    for (ts, id, msg) in [
        (
            1767225598_u64,
            "11111111111111111111111111111111",
            "previous boot",
        ),
        (1767225599, boot.as_str(), "before cutoff"),
        (1767225600, boot.as_str(), "at cutoff"),
    ] {
        writeln!(
            export,
            "__REALTIME_TIMESTAMP={ts}000000\n_BOOT_ID={id}\n_SYSTEMD_UNIT=kubelet.service\nSYSLOG_IDENTIFIER=kubelet\nMESSAGE={msg}\n"
        )
        .unwrap();
    }
    std::fs::write(dir.join("input.export"), export).unwrap();
    assert!(
        Command::new("/usr/lib/systemd/systemd-journal-remote")
            .current_dir(dir)
            .args(["--output=test.journal", "input.export"])
            .status()
            .unwrap()
            .success()
    );
    std::fs::write(
        dir.join("journalctl"),
        r#"#!/bin/sh
exec /usr/bin/journalctl --file="${0%/*}/test.journal" "$@"
"#,
    )
    .unwrap();
    for (suffix, extra, expected) in [
        (
            "",
            &[][..],
            vec!["previous boot", "before cutoff", "at cutoff"],
        ),
        (
            "&boot=0",
            &["--boot", "0"][..],
            vec!["before cutoff", "at cutoff"],
        ),
        (
            "&sinceTime=2026-01-01T00:00:00Z",
            &["--since", "2026-01-01 00:00:00 UTC"][..],
            vec!["at cutoff"],
        ),
    ] {
        let reference = Command::new(dir.join("journalctl"))
            .args([
                "--utc",
                "--no-pager",
                "--output=short-precise",
                "-u",
                "kubelet",
            ])
            .args(extra)
            .env("LC_ALL", "C.UTF-8")
            .output()
            .unwrap();
        assert!(reference.status.success(), "{reference:?}");
        let logs = String::from_utf8(reference.stdout).unwrap();
        assert_eq!(
            // Journalctl inserts a boot separator between records. The HTTPS
            // comparison below still checks every byte, including the separator.
            logs.lines()
                .filter(|line| !line.starts_with("-- Boot "))
                .map(|l| l.split_once("kubelet: ").unwrap().1)
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            r.get(&format!("/logs/?query=kubelet{suffix}")).await,
            ok(&logs)
        );
    }
}
