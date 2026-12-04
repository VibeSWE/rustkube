//! Live kernel E2E verification for Phase-0 spike `spike-tailscale-hybrid-proxy`.
//!
//! Gated behind `RK_PROXY_SPIKE_E2E=1` or `RK_REQUIRE_PRIVILEGED=1`:
//! * Unprivileged Tier-1 CI skips cleanly in `< 1 ms`.
//! * Privileged `gboat` Linux 7.0 VM runs all 4 full live-kernel proofs:
//!   1. `nfnetlink` rejected-batch abort returns `Err` promptly without hanging,
//!      leaving the socket clean for subsequent commits.
//!   2. Pure-Rust `nfnetlink` concatenated DNAT maps, idempotent `bootstrap()`,
//!      multi-backend `numgen` (including Multi->Multi, Multi->Single, Single->Multi),
//!      `remove_service` + refcounted `@hairpin_v4`, post-commit state preservation on
//!      failed commit, TCP+UDP 0-endpoint `ECONNREFUSED`, live masked `fwmark`
//!      preservation for BOTH Tailscale `0x40000` (subnet) and `0x80000` (bypass)
//!      alongside RustKube `0x4000`, and clean atomic teardown.
//!   3. 1280-MTU simulated `tailscale0` + 1500-MTU pod `veth` + `rk-cni`
//!      per-route `RTAX_MTU=1280` + wire-level `AF_PACKET` TCP SYN/SYN-ACK MSS
//!      clamping proof (`1460 -> 1240` on BOTH `iif` and `oif`, zero PMTUD
//!      ambiguity) + 64 KiB DF-enabled (`IP_PMTUDISC_DO`) transfer.
//!   4. Real Linux 7.0 `BPF_MAP_TYPE_SK_STORAGE` + `BPF_F_NO_PREALLOC` +
//!      `cgroup/connect4` & `cgroup/sendmsg4` probe, `bpftool map show -j`
//!      `bytes_memlock` measured empty, populated (128 Services + 256 endpoints
//!      `< 0.35 MiB`), and full-capacity (1024 Services + 4096 endpoints `<= 2 MiB`),
//!      non-tautological hybrid coexistence with negative control, and verified
//!      cgroup v2 + bpffs pin directory removal on `Drop`.

#![forbid(unsafe_code)]
#![allow(
    clippy::cognitive_complexity,
    clippy::print_stderr,
    clippy::too_many_lines
)]

use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rk_cni::{
    NetnsHandle, NetnsManager, TAILSCALE_MTU, clamp_routes_mtu_in_netns, get_link_info_in_netns,
    list_routes_in_netns, run_in_netns,
};
use rk_proxy_spike::bpf_probe::{
    ADR023_TARGET_BPF_MEMLOCK_BYTES, ADR024_HARD_GATE_BPF_MEMLOCK_BYTES, BPF_F_NO_PREALLOC,
    LiveBpfSocketLb, create_private_unique_dir, find_bpftool, probe_kernel_bpf_features,
};
use rk_proxy_spike::fwmark::{TAILSCALE_BYPASS_MARK, TAILSCALE_SUBNET_MARK};
use rk_proxy_spike::nfnetlink::{NFPROTO_INET, NftBatch, NftClient};
use rk_proxy_spike::proxy_nft::{
    BackendEndpoint, Protocol, ProxyNftController, RUSTKUBE_TABLE, ServiceKey, ServiceSpec,
    TAILSCALE_IFACE, TAILSCALE_IPV4_MSS, install_proxy_pod_dnat_table, install_tailscale_sim_table,
};
use rk_proxy_spike::rtnetlink;
use rustix::net::sockopt::{self, Timeout};
use rustix::net::{AddressFamily, RecvFlags, SocketFlags, SocketType, eth};

static E2E_SERIAL: Mutex<()> = Mutex::new(());

fn env_truthy(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes" | "YES"))
}

/// Gate privileged tests: skip cleanly unless `RK_PROXY_SPIKE_E2E=1` or
/// `RK_REQUIRE_PRIVILEGED=1` is set; when set, require root (fail loudly).
fn require_e2e_or_skip(test_name: &str) -> bool {
    let enabled = env_truthy("RK_PROXY_SPIKE_E2E") || env_truthy("RK_REQUIRE_PRIVILEGED");
    if !enabled {
        eprintln!(
            "SKIP {test_name}: set RK_PROXY_SPIKE_E2E=1 or RK_REQUIRE_PRIVILEGED=1 to run live kernel tests"
        );
        return false;
    }
    assert!(
        rustix::process::geteuid().is_root(),
        "{test_name}: RK_PROXY_SPIKE_E2E / RK_REQUIRE_PRIVILEGED is set, but process is not root"
    );
    true
}

fn set_sysctl(path: &str, val: &str) {
    let res = fs::write(path, val);
    assert!(res.is_ok(), "write sysctl {path}={val}: {res:?}");
}

/// Incrementally populated RAII netns container so a failure creating namespace #N
/// still cleans up namespaces #1..#(N-1) and removes the private `run_dir`.
struct NetnsPool {
    mgr: NetnsManager,
    run_dir: PathBuf,
    handles: Vec<NetnsHandle>,
}

impl NetnsPool {
    fn new(tag: &str) -> Self {
        let run_dir = create_private_unique_dir(&std::env::temp_dir(), &format!("rk_spike_{tag}"))
            .expect("create private topology run_dir");
        let mgr = NetnsManager::new(&run_dir);
        Self {
            mgr,
            run_dir,
            handles: Vec::with_capacity(5),
        }
    }

    fn create_ns(&mut self, name: &str) -> PathBuf {
        let handle = self.mgr.create(name).expect("create netns");
        let path = handle.path.clone();
        self.handles.push(handle);
        path
    }
}

impl Drop for NetnsPool {
    fn drop(&mut self) {
        for ns in self.handles.iter().rev() {
            drop(self.mgr.delete(&ns.path));
        }
        drop(fs::remove_dir_all(&self.run_dir));
    }
}

/// Five-namespace isolated cluster topology with incremental RAII cleanup:
/// * `node_ns`: K8s node host netns (`tailscale0` MTU 1280 + 3 pod host veths MTU 1500)
/// * `tailnet_ns`: remote Tailscale peer behind `tailscale0` (`100.64.0.2/30`)
/// * `proxy_pod_ns`: Tailscale Operator proxy pod (`10.244.1.2/30`, dev MTU 1500)
/// * `backend1_ns`: backend pod 1 (`10.244.2.2/30`, dev MTU 1500)
/// * `backend2_ns`: backend pod 2 (`10.244.3.2/30`, dev MTU 1500)
struct SpikeTopology {
    _pool: NetnsPool,
    node_ns: PathBuf,
    tailnet_ns: PathBuf,
    proxy_pod_ns: PathBuf,
    backend1_ns: PathBuf,
    backend2_ns: PathBuf,
}

impl SpikeTopology {
    fn create(tag: &str) -> Self {
        let mut pool = NetnsPool::new(tag);
        let node_ns = pool.create_ns("node");
        let tailnet_ns = pool.create_ns("tailnet");
        let proxy_pod_ns = pool.create_ns("proxy-pod");
        let backend1_ns = pool.create_ns("backend1");
        let backend2_ns = pool.create_ns("backend2");

        let topo = Self {
            _pool: pool,
            node_ns,
            tailnet_ns,
            proxy_pod_ns,
            backend1_ns,
            backend2_ns,
        };
        topo.wire_links();
        topo
    }

    fn wire_links(&self) {
        let tailnet_path = self.tailnet_ns.clone();
        let proxy_path = self.proxy_pod_ns.clone();
        let be1_path = self.backend1_ns.clone();
        let be2_path = self.backend2_ns.clone();

        run_in_netns(&self.node_ns, move || {
            set_sysctl("/proc/sys/net/ipv4/ip_forward", "1");
            set_sysctl("/proc/sys/net/ipv4/conf/all/rp_filter", "0");
            set_sysctl("/proc/sys/net/ipv4/conf/default/rp_filter", "0");

            let links: [(&str, &str, &Path, u32, u32, Ipv4Addr); 4] = [
                (
                    TAILSCALE_IFACE,
                    "eth0",
                    &tailnet_path,
                    TAILSCALE_MTU,
                    TAILSCALE_MTU,
                    Ipv4Addr::new(100, 64, 0, 1),
                ),
                (
                    "veth-proxy",
                    "eth0",
                    &proxy_path,
                    1500,
                    1500,
                    Ipv4Addr::new(10, 244, 1, 1),
                ),
                (
                    "veth-be1",
                    "eth0",
                    &be1_path,
                    1500,
                    1500,
                    Ipv4Addr::new(10, 244, 2, 1),
                ),
                (
                    "veth-be2",
                    "eth0",
                    &be2_path,
                    1500,
                    1500,
                    Ipv4Addr::new(10, 244, 3, 1),
                ),
            ];

            for (host_if, peer_if, peer_ns, host_mtu, peer_mtu, host_ip) in links {
                let peer_file = File::open(peer_ns).expect("open peer netns");
                rtnetlink::create_veth_pair(host_if, peer_if, &peer_file, host_mtu, peer_mtu)
                    .expect("create veth pair");
                rtnetlink::set_link_up(host_if, Some(host_mtu)).expect("bring host veth UP");
                rtnetlink::add_ipv4_addr(host_if, host_ip, 30).expect("add host IPv4");
                set_sysctl(&format!("/proc/sys/net/ipv4/conf/{host_if}/rp_filter"), "0");
            }
            Ok(())
        })
        .expect("configure node_ns");

        let peers: [(&Path, Ipv4Addr, Ipv4Addr, u32, bool); 4] = [
            (
                &self.tailnet_ns,
                Ipv4Addr::new(100, 64, 0, 2),
                Ipv4Addr::new(100, 64, 0, 1),
                TAILSCALE_MTU,
                false,
            ),
            (
                &self.proxy_pod_ns,
                Ipv4Addr::new(10, 244, 1, 2),
                Ipv4Addr::new(10, 244, 1, 1),
                1500,
                true,
            ),
            (
                &self.backend1_ns,
                Ipv4Addr::new(10, 244, 2, 2),
                Ipv4Addr::new(10, 244, 2, 1),
                1500,
                false,
            ),
            (
                &self.backend2_ns,
                Ipv4Addr::new(10, 244, 3, 2),
                Ipv4Addr::new(10, 244, 3, 1),
                1500,
                false,
            ),
        ];

        for (ns_path, ip, gw, dev_mtu, enable_forward) in peers {
            run_in_netns(ns_path, move || {
                if enable_forward {
                    set_sysctl("/proc/sys/net/ipv4/ip_forward", "1");
                }
                set_sysctl("/proc/sys/net/ipv4/conf/all/rp_filter", "0");
                set_sysctl("/proc/sys/net/ipv4/conf/eth0/rp_filter", "0");
                rtnetlink::set_link_up("eth0", Some(dev_mtu)).expect("bring eth0 UP");
                rtnetlink::add_ipv4_addr("eth0", ip, 30).expect("add eth0 IPv4");
                rtnetlink::add_ipv4_route(None, Some(gw), Some("eth0"), None)
                    .expect("add default route");
                Ok(())
            })
            .expect("configure peer netns");
        }
    }
}

struct BackendServers {
    stop: Arc<AtomicBool>,
    handles: Vec<thread::JoinHandle<()>>,
}

impl BackendServers {
    fn spawn_tcp_responder(ns_path: &Path, bind: SocketAddrV4, reply: &'static str) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let ns = ns_path.to_path_buf();
        let ready = Arc::new(AtomicBool::new(false));
        let ready_bg = Arc::clone(&ready);

        let handle = thread::spawn(move || {
            drop(run_in_netns(&ns, move || {
                let listener = TcpListener::bind(bind).expect("bind TCP backend");
                listener.set_nonblocking(true).expect("set_nonblocking");
                ready_bg.store(true, Ordering::Release);
                while !stop_bg.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            drop(stream.set_read_timeout(Some(Duration::from_secs(2))));
                            let mut buf = [0u8; 1024];
                            drop(stream.read(&mut buf));
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{reply}",
                                reply.len()
                            );
                            drop(stream.write_all(resp.as_bytes()));
                            drop(stream.flush());
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
                Ok(())
            }));
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        while !ready.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline, "TCP responder failed to bind");
            thread::sleep(Duration::from_millis(2));
        }

        Self {
            stop,
            handles: vec![handle],
        }
    }

    fn spawn_tcp_echo(ns_path: &Path, bind: SocketAddrV4) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let ns = ns_path.to_path_buf();
        let ready = Arc::new(AtomicBool::new(false));
        let ready_bg = Arc::clone(&ready);

        let handle = thread::spawn(move || {
            drop(run_in_netns(&ns, move || {
                let listener = TcpListener::bind(bind).expect("bind TCP echo");
                listener.set_nonblocking(true).expect("set_nonblocking");
                ready_bg.store(true, Ordering::Release);
                while !stop_bg.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            drop(stream.set_read_timeout(Some(Duration::from_secs(5))));
                            drop(stream.set_write_timeout(Some(Duration::from_secs(5))));
                            #[allow(clippy::let_underscore_must_use)]
                            let _ = sockopt::set_ip_mtu_discover(
                                &stream,
                                sockopt::Ipv4PathMtuDiscovery::DO,
                            );
                            let mut buf = [0u8; 4096];
                            loop {
                                match stream.read(&mut buf) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if stream.write_all(&buf[..n]).is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
                Ok(())
            }));
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        while !ready.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline, "TCP echo failed to bind");
            thread::sleep(Duration::from_millis(2));
        }

        Self {
            stop,
            handles: vec![handle],
        }
    }

    fn spawn_udp_responder(ns_path: &Path, bind: SocketAddrV4, reply: &'static str) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let ns = ns_path.to_path_buf();
        let ready = Arc::new(AtomicBool::new(false));
        let ready_bg = Arc::clone(&ready);

        let handle = thread::spawn(move || {
            drop(run_in_netns(&ns, move || {
                let sock = UdpSocket::bind(bind).expect("bind UDP backend");
                sock.set_read_timeout(Some(Duration::from_millis(25)))
                    .expect("set_read_timeout");
                ready_bg.store(true, Ordering::Release);
                let mut buf = [0u8; 1024];
                while !stop_bg.load(Ordering::Acquire) {
                    if let Ok((_n, peer)) = sock.recv_from(&mut buf) {
                        drop(sock.send_to(reply.as_bytes(), peer));
                    }
                }
                Ok(())
            }));
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        while !ready.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline, "UDP responder failed to bind");
            thread::sleep(Duration::from_millis(2));
        }

        Self {
            stop,
            handles: vec![handle],
        }
    }
}

impl Drop for BackendServers {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for h in self.handles.drain(..) {
            drop(h.join());
        }
    }
}

fn http_get_from_netns_timeout(
    ns_path: &Path,
    target: SocketAddrV4,
    timeout: Duration,
) -> Result<String, std::io::Error> {
    let ns = ns_path.to_path_buf();
    run_in_netns(&ns, move || {
        let mut stream = match TcpStream::connect_timeout(&target.into(), timeout) {
            Ok(s) => s,
            Err(e) => return Ok(Err(e)),
        };
        stream.set_read_timeout(Some(timeout)).ok();
        stream.set_write_timeout(Some(timeout)).ok();
        if let Err(e) = stream.write_all(b"GET / HTTP/1.1\r\nHost: svc\r\n\r\n") {
            return Ok(Err(e));
        }
        let mut resp = String::new();
        if let Err(e) = stream.read_to_string(&mut resp) {
            return Ok(Err(e));
        }
        Ok(Ok(resp))
    })
    .expect("run_in_netns http_get")
}

fn http_get_from_netns(ns_path: &Path, target: SocketAddrV4) -> Result<String, std::io::Error> {
    http_get_from_netns_timeout(ns_path, target, Duration::from_secs(3))
}

fn udp_exchange_from_netns(ns_path: &Path, target: SocketAddrV4) -> String {
    run_in_netns(ns_path, move || {
        let sock = UdpSocket::bind("0.0.0.0:0").expect("bind UDP client");
        sock.set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set_read_timeout");
        sock.send_to(b"ping", target).expect("send UDP");
        let mut buf = [0u8; 256];
        let (n, _) = sock.recv_from(&mut buf).expect("recv UDP");
        Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
    })
    .expect("run_in_netns udp_exchange")
}

fn udp_connected_expect_err(ns_path: &Path, target: SocketAddrV4) -> std::io::Error {
    run_in_netns(ns_path, move || {
        let sock = UdpSocket::bind("0.0.0.0:0").expect("bind UDP client");
        sock.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set_read_timeout");
        sock.connect(target).expect("connect UDP socket");
        sock.send(b"ping").expect("send initial UDP probe");
        let mut buf = [0u8; 64];
        let err = sock
            .recv(&mut buf)
            .expect_err("0-endpoint UDP service must return ICMP port-unreachable");
        Ok(err)
    })
    .expect("run_in_netns udp_connected_expect_err")
}

/// Extract the TCP MSS option value (`kind == 2, len == 4`) from a raw IPv4 TCP packet
/// matching `(want_src, want_dst, want_syn_ack)`.
fn parse_ipv4_tcp_syn_mss(
    pkt: &[u8],
    want_src: Ipv4Addr,
    want_dst: Ipv4Addr,
    want_ack_flag: bool,
) -> Option<u16> {
    if pkt.len() < 20 {
        return None;
    }
    let version = pkt[0] >> 4;
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if version != 4 || ihl < 20 || pkt.len() < ihl + 20 {
        return None;
    }
    if pkt[9] != 6 {
        return None; // Not TCP
    }
    let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    if src != want_src || dst != want_dst {
        return None;
    }
    let tcp = &pkt[ihl..];
    let data_off = usize::from(tcp[12] >> 4) * 4;
    if data_off < 20 || tcp.len() < data_off {
        return None;
    }
    let flags = tcp[13];
    let is_syn = (flags & 0x02) != 0;
    let is_ack = (flags & 0x10) != 0;
    if !is_syn || is_ack != want_ack_flag {
        return None;
    }
    let opts = &tcp[20..data_off];
    let mut i = 0usize;
    while i < opts.len() {
        match opts[i] {
            0 => break,  // EOL
            1 => i += 1, // NOP
            2 => {
                if i + 4 <= opts.len() && opts[i + 1] == 4 {
                    return Some(u16::from_be_bytes([opts[i + 2], opts[i + 3]]));
                }
                return None;
            }
            _ => {
                if i + 1 >= opts.len() {
                    break;
                }
                let opt_len = usize::from(opts[i + 1]);
                if opt_len < 2 {
                    break;
                }
                i = i.saturating_add(opt_len);
            }
        }
    }
    None
}

/// Spawn a pure-Rust `AF_PACKET` (`SocketType::DGRAM`, `ETH_P_IP`) sniffer inside
/// `ns_path` that captures the first matching TCP SYN or SYN-ACK MSS option value.
fn spawn_tcp_mss_sniffer(
    ns_path: &Path,
    want_src: Ipv4Addr,
    want_dst: Ipv4Addr,
    want_ack_flag: bool,
) -> thread::JoinHandle<Option<u16>> {
    let ns = ns_path.to_path_buf();
    let ready = Arc::new(AtomicBool::new(false));
    let ready_bg = Arc::clone(&ready);
    let handle = thread::spawn(move || {
        run_in_netns(&ns, move || {
            let sock = rustix::net::socket_with(
                AddressFamily::PACKET,
                SocketType::DGRAM,
                SocketFlags::CLOEXEC,
                Some(eth::IP),
            )
            .expect("open AF_PACKET DGRAM ETH_P_IP");
            sockopt::set_socket_timeout(&sock, Timeout::Recv, Some(Duration::from_secs(3)))
                .expect("set AF_PACKET SO_RCVTIMEO");
            ready_bg.store(true, Ordering::Release);

            let mut buf = [0u8; 2048];
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                match rustix::net::recv(&sock, &mut buf, RecvFlags::empty()) {
                    Ok((n, _)) if n > 0 => {
                        if let Some(mss) =
                            parse_ipv4_tcp_syn_mss(&buf[..n], want_src, want_dst, want_ack_flag)
                        {
                            return Ok(Some(mss));
                        }
                    }
                    Ok(_) => continue,
                    Err(_) => break,
                }
            }
            Ok(None)
        })
        .expect("run_in_netns AF_PACKET sniffer")
    });

    let deadline = Instant::now() + Duration::from_secs(3);
    while !ready.load(Ordering::Acquire) {
        assert!(
            Instant::now() < deadline,
            "AF_PACKET sniffer failed to start"
        );
        thread::sleep(Duration::from_millis(2));
    }
    handle
}

#[test]
fn e2e_nfnetlink_rejected_batch_returns_err_promptly_without_hanging() {
    if !require_e2e_or_skip("e2e_nfnetlink_rejected_batch_returns_err_promptly_without_hanging") {
        return;
    }
    let _lock = E2E_SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut pool = NetnsPool::new("batch-abort");
    let ns = pool.create_ns("abort-node");

    run_in_netns(&ns, || {
        let client = NftClient::open().expect("open NftClient");

        // Intentionally invalid batch: delete a nonexistent table (triggers Linux 7.0
        // nfnetlink_rcv_batch abort with inner ENOENT and NO BATCH_END ACK!).
        let mut bad = NftBatch::new();
        bad.delete_table(NFPROTO_INET, "nonexistent_table_for_abort_test")
            .expect("queue bad delete_table");

        let start = Instant::now();
        let err = client
            .commit(bad)
            .expect_err("invalid batch must return kernel error");
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(1),
            "rejected batch must return promptly without waiting for SO_RCVTIMEO, took {elapsed:?} (err={err})"
        );
        assert!(
            err.detail().contains("-2") || err.detail().contains("No such file"),
            "expected ENOENT (-2), got {err}"
        );

        // Verify socket receive queue was drained cleanly: a subsequent valid batch succeeds!
        let mut good = NftBatch::new();
        good.add_table(NFPROTO_INET, "after_abort_ok")
            .expect("queue good add_table");
        client
            .commit(good)
            .expect("valid batch after aborted batch must succeed cleanly");
        let tables = client.list_tables(NFPROTO_INET).expect("list tables");
        assert!(tables.iter().any(|t| t == "after_abort_ok"));

        eprintln!(
            "MEASURED_BATCH_ABORT: elapsed_us={} err={err}",
            elapsed.as_micros()
        );
        Ok(())
    })
    .expect("batch abort E2E");
}

#[test]
fn e2e_nfnetlink_80_invalid_deletes_then_valid_table_same_socket() {
    if !require_e2e_or_skip("e2e_nfnetlink_80_invalid_deletes_then_valid_table_same_socket") {
        return;
    }
    let _lock = E2E_SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut pool = NetnsPool::new("batch-abort-80");
    let ns = pool.create_ns("abort80-node");

    run_in_netns(&ns, || {
        let client = NftClient::open().expect("open NftClient");

        // Regression test: submit an 80-invalid-delete batch (> old 64-read drain cap)
        // so Linux queues many NLMSG_ERROR replies, then immediately commit a valid
        // table creation on the SAME NftClient socket and verify Ok + table exists.
        let mut bad80 = NftBatch::new();
        for i in 0..80 {
            bad80
                .delete_table(NFPROTO_INET, &format!("nonexistent_abort80_{i}"))
                .expect("queue bad delete_table");
        }
        let start = Instant::now();
        let err = client
            .commit(bad80)
            .expect_err("80-invalid-delete batch must return kernel error");
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(1),
            "80-invalid-delete batch must abort promptly without hanging, took {elapsed:?} (err={err})"
        );

        let mut good = NftBatch::new();
        good.add_table(NFPROTO_INET, "after_80_abort_ok")
            .expect("queue valid add_table");
        client
            .commit(good)
            .expect("valid table creation on same socket after 80-invalid-delete batch must succeed");

        let tables = client.list_tables(NFPROTO_INET).expect("list inet tables");
        assert!(
            tables.iter().any(|t| t == "after_80_abort_ok"),
            "created table `after_80_abort_ok` must exist, got {tables:?}"
        );

        eprintln!(
            "MEASURED_BATCH_ABORT_80: elapsed_us={} err={err} tables={tables:?}",
            elapsed.as_micros()
        );
        Ok(())
    })
    .expect("80-invalid-delete batch regression E2E");
}

#[test]
fn e2e_nft_concat_dnat_fwmark_isolation_and_complete_dataplane() {
    if !require_e2e_or_skip("e2e_nft_concat_dnat_fwmark_isolation_and_complete_dataplane") {
        return;
    }
    let _lock = E2E_SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let topo = SpikeTopology::create("nft-full");

    let _be1_tcp = BackendServers::spawn_tcp_responder(
        &topo.backend1_ns,
        SocketAddrV4::new(Ipv4Addr::new(10, 244, 2, 2), 8080),
        "backend-1",
    );
    let _be2_tcp = BackendServers::spawn_tcp_responder(
        &topo.backend2_ns,
        SocketAddrV4::new(Ipv4Addr::new(10, 244, 3, 2), 8080),
        "backend-2",
    );
    let _be2b_tcp = BackendServers::spawn_tcp_responder(
        &topo.backend2_ns,
        SocketAddrV4::new(Ipv4Addr::new(10, 244, 3, 2), 8081),
        "backend-2b",
    );
    let _be1_udp = BackendServers::spawn_udp_responder(
        &topo.backend1_ns,
        SocketAddrV4::new(Ipv4Addr::new(10, 244, 2, 2), 5353),
        "udp-backend-1",
    );

    let single_tcp = ServiceKey {
        cluster_ip: Ipv4Addr::new(10, 96, 0, 10),
        proto: Protocol::Tcp,
        port: 80,
    };
    let single_udp = ServiceKey {
        cluster_ip: Ipv4Addr::new(10, 96, 0, 53),
        proto: Protocol::Udp,
        port: 5353,
    };
    let multi_tcp = ServiceKey {
        cluster_ip: Ipv4Addr::new(10, 96, 0, 20),
        proto: Protocol::Tcp,
        port: 80,
    };
    let hairpin_tcp = ServiceKey {
        cluster_ip: Ipv4Addr::new(10, 96, 0, 30),
        proto: Protocol::Tcp,
        port: 80,
    };
    let empty_tcp = ServiceKey {
        cluster_ip: Ipv4Addr::new(10, 96, 0, 99),
        proto: Protocol::Tcp,
        port: 80,
    };
    let empty_udp = ServiceKey {
        cluster_ip: Ipv4Addr::new(10, 96, 0, 99),
        proto: Protocol::Udp,
        port: 5353,
    };

    let ep1 = BackendEndpoint {
        ip: Ipv4Addr::new(10, 244, 2, 2),
        port: 8080,
    };
    let ep2 = BackendEndpoint {
        ip: Ipv4Addr::new(10, 244, 3, 2),
        port: 8080,
    };
    let ep2b = BackendEndpoint {
        ip: Ipv4Addr::new(10, 244, 3, 2),
        port: 8081,
    };
    let ep1_udp = BackendEndpoint {
        ip: Ipv4Addr::new(10, 244, 2, 2),
        port: 5353,
    };

    let node_path = topo.node_ns.clone();
    let proxy_path = topo.proxy_pod_ns.clone();
    let tailnet_path = topo.tailnet_ns.clone();
    let be1_path = topo.backend1_ns.clone();

    run_in_netns(&node_path, move || {
        // Simulate BOTH upstream Tailscale marks:
        // * tailscale0 ingress -> 0x40000 (TailscaleSubnetMark)
        // * veth-proxy ingress -> 0x80000 (TailscaleBypassMark)
        install_tailscale_sim_table(
            "tailscale_sim",
            &[
                (TAILSCALE_IFACE, TAILSCALE_SUBNET_MARK),
                ("veth-proxy", TAILSCALE_BYPASS_MARK),
            ],
        )
        .expect("install tailscale_sim");

        let mut ctrl = ProxyNftController::open().expect("open ProxyNftController");

        // 0. Idempotent bootstrap: calling bootstrap() twice NEVER duplicates rules!
        ctrl.bootstrap().expect("bootstrap #1");
        ctrl.bootstrap().expect("bootstrap #2 (idempotent)");
        assert_eq!(ctrl.chain_counters("postrouting").unwrap().len(), 2);
        assert_eq!(ctrl.chain_counters("filter_prerouting").unwrap().len(), 2);
        assert_eq!(ctrl.chain_counters("mangle_forward").unwrap().len(), 2);

        // Incremental upserts (no table flush!).
        let ops_single = ctrl
            .upsert_service(&ServiceSpec {
                key: single_tcp,
                backends: vec![ep1],
            })
            .expect("upsert single TCP");
        assert!(
            ops_single <= 2,
            "single upsert should emit <= 2 netlink ops, got {ops_single}"
        );
        assert_eq!(ctrl.hairpin_refcount(ep1.ip), 1);

        ctrl.upsert_service(&ServiceSpec {
            key: single_udp,
            backends: vec![ep1_udp],
        })
        .expect("upsert single UDP");
        assert_eq!(ctrl.hairpin_refcount(ep1.ip), 2);

        ctrl.upsert_service(&ServiceSpec {
            key: multi_tcp,
            backends: vec![ep1, ep2],
        })
        .expect("upsert multi TCP");
        assert_eq!(ctrl.hairpin_refcount(ep1.ip), 3);
        assert_eq!(ctrl.hairpin_refcount(ep2.ip), 1);

        ctrl.upsert_service(&ServiceSpec {
            key: hairpin_tcp,
            backends: vec![ep1],
        })
        .expect("upsert hairpin TCP");
        assert_eq!(ctrl.hairpin_refcount(ep1.ip), 4);

        ctrl.upsert_service(&ServiceSpec {
            key: empty_tcp,
            backends: vec![],
        })
        .expect("upsert 0-endpoint TCP");

        ctrl.upsert_service(&ServiceSpec {
            key: empty_udp,
            backends: vec![],
        })
        .expect("upsert 0-endpoint UDP");

        // Install Tailscale Operator in-pod-netns DNAT inside `proxy_pod_ns`.
        run_in_netns(&proxy_path, move || {
            install_proxy_pod_dnat_table(
                Ipv4Addr::new(10, 244, 1, 2),
                9000,
                Protocol::Tcp,
                single_tcp.cluster_ip,
                single_tcp.port,
            )
            .expect("install proxy pod DNAT table");
            Ok(())
        })
        .expect("proxy pod DNAT setup");

        // 1a. Tailscale subnet-marked (`0x40000`) direct tailnet -> ClusterIP -> carries `0x44000`!
        let r_subnet = http_get_from_netns(&tailnet_path, SocketAddrV4::new(single_tcp.cluster_ip, 80))
            .expect("tailnet direct TCP to ClusterIP (0x40000 + 0x4000)");
        assert!(r_subnet.ends_with("backend-1"), "got {r_subnet:?}");

        // 1b. Tailscale bypass-marked (`0x80000`) proxy-pod -> ClusterIP -> carries `0x84000`!
        let r1 = http_get_from_netns(&proxy_path, SocketAddrV4::new(single_tcp.cluster_ip, 80))
            .expect("proxy-pod TCP to ClusterIP (0x80000 + 0x4000)");
        assert!(r1.ends_with("backend-1"), "expected backend-1, got {r1:?}");

        // 2. Real Tailscale Operator proxy-pod in-netns DNAT ingress:
        //    tailnet_ns -> 10.244.1.2:9000 (proxy pod DNAT) -> 10.96.0.10:80 -> backend-1.
        let r_ts = http_get_from_netns(
            &tailnet_path,
            SocketAddrV4::new(Ipv4Addr::new(10, 244, 1, 2), 9000),
        )
        .expect("tailnet -> proxy-pod in-netns DNAT -> ClusterIP");
        assert!(r_ts.ends_with("backend-1"), "got {r_ts:?}");

        // 3. UDP ClusterIP DNAT.
        let r_udp = udp_exchange_from_netns(
            &proxy_path,
            SocketAddrV4::new(single_udp.cluster_ip, single_udp.port),
        );
        assert_eq!(r_udp, "udp-backend-1");

        // 4. Multi-backend load balancing (`@svc_vmap_v4` + `numgen` concatenated DNAT).
        let mut hit_b1 = 0usize;
        let mut hit_b2 = 0usize;
        for _ in 0..6 {
            let r = http_get_from_netns(&proxy_path, SocketAddrV4::new(multi_tcp.cluster_ip, 80))
                .expect("multi-backend TCP");
            if r.ends_with("backend-1") {
                hit_b1 += 1;
            } else if r.ends_with("backend-2") {
                hit_b2 += 1;
            } else {
                panic!("unexpected multi-backend response: {r:?}");
            }
        }
        assert_eq!(hit_b1, 3);
        assert_eq!(hit_b2, 3);

        // 5. Hairpin (backend1 -> ClusterIP -> backend1).
        let r_hp = http_get_from_netns(&be1_path, SocketAddrV4::new(hairpin_tcp.cluster_ip, 80))
            .expect("hairpin TCP");
        assert!(r_hp.ends_with("backend-1"), "got {r_hp:?}");

        // 6. Lifecycle transitions:
        // 6a. Incremental Single->Single endpoint swap (`ep1` -> `ep2`) with exactly 2 netlink ops.
        let ops_swap = ctrl
            .upsert_service(&ServiceSpec {
                key: single_tcp,
                backends: vec![ep2],
            })
            .expect("incremental swap to backend-2");
        assert_eq!(ops_swap, 2, "incremental single swap must emit exactly 2 ops");
        assert_eq!(ctrl.hairpin_refcount(ep1.ip), 3);
        assert_eq!(ctrl.hairpin_refcount(ep2.ip), 2);
        let r_swapped =
            http_get_from_netns(&proxy_path, SocketAddrV4::new(single_tcp.cluster_ip, 80))
                .expect("post-swap TCP");
        assert!(r_swapped.ends_with("backend-2"), "got {r_swapped:?}");

        // 6b. Multi->Multi update (`[ep1, ep2]` -> `[ep2, ep2b]`, generation-versioned chain/map).
        let ops_m2m = ctrl
            .upsert_service(&ServiceSpec {
                key: multi_tcp,
                backends: vec![ep2, ep2b],
            })
            .expect("Multi->Multi update");
        assert!(ops_m2m > 0);
        assert_eq!(ctrl.hairpin_refcount(ep1.ip), 2);
        assert_eq!(ctrl.hairpin_refcount(ep2.ip), 2);
        let (mut m2, mut m2b) = (0usize, 0usize);
        for _ in 0..4 {
            let r = http_get_from_netns(&proxy_path, SocketAddrV4::new(multi_tcp.cluster_ip, 80))
                .expect("Multi->Multi TCP");
            if r.ends_with("backend-2") {
                m2 += 1;
            } else if r.ends_with("backend-2b") {
                m2b += 1;
            } else {
                panic!("unexpected Multi->Multi response: {r:?}");
            }
        }
        assert_eq!(m2, 2);
        assert_eq!(m2b, 2);

        // 6c. Multi->Single transition (`[ep2, ep2b]` -> `[ep1]`).
        ctrl.upsert_service(&ServiceSpec {
            key: multi_tcp,
            backends: vec![ep1],
        })
        .expect("Multi->Single transition");
        assert_eq!(ctrl.hairpin_refcount(ep1.ip), 3);
        assert_eq!(ctrl.hairpin_refcount(ep2.ip), 1);
        for _ in 0..3 {
            let r = http_get_from_netns(&proxy_path, SocketAddrV4::new(multi_tcp.cluster_ip, 80))
                .expect("Multi->Single TCP");
            assert!(r.ends_with("backend-1"), "got {r:?}");
        }

        // 6d. Single->Multi transition (`[ep2]` -> `[ep1, ep2b]`).
        ctrl.upsert_service(&ServiceSpec {
            key: single_tcp,
            backends: vec![ep1, ep2b],
        })
        .expect("Single->Multi transition");
        let (mut s1, mut s2b) = (0usize, 0usize);
        for _ in 0..4 {
            let r = http_get_from_netns(&proxy_path, SocketAddrV4::new(single_tcp.cluster_ip, 80))
                .expect("Single->Multi TCP");
            if r.ends_with("backend-1") {
                s1 += 1;
            } else if r.ends_with("backend-2b") {
                s2b += 1;
            } else {
                panic!("unexpected Single->Multi response: {r:?}");
            }
        }
        assert_eq!(s1, 2);
        assert_eq!(s2b, 2);

        // 7. Zero-endpoint deterministic ECONNREFUSED (BOTH TCP RST and UDP ICMPX!).
        let tcp_err = http_get_from_netns(&proxy_path, SocketAddrV4::new(empty_tcp.cluster_ip, 80))
            .expect_err("0-endpoint TCP service must reject");
        assert_eq!(tcp_err.kind(), ErrorKind::ConnectionRefused);

        let udp_err = udp_connected_expect_err(
            &proxy_path,
            SocketAddrV4::new(empty_udp.cluster_ip, empty_udp.port),
        );
        assert_eq!(
            udp_err.kind(),
            ErrorKind::ConnectionRefused,
            "0-endpoint UDP service must return ECONNREFUSED, got {udp_err:?}"
        );

        let rej_counters = ctrl
            .chain_counters("filter_prerouting")
            .expect("dump filter_prerouting counters");
        assert_eq!(rej_counters.len(), 2);
        assert!(rej_counters[0].packets > 0, "TCP RST reject rule must fire");
        assert!(
            rej_counters[1].packets > 0,
            "UDP ICMPX port-unreachable reject rule must fire"
        );

        // 8. Verify live kernel fwmark counters on BOTH `tailscale_sim` (0x40000 & 0x80000)
        //    and `rustkube_proxy` (hairpin + 0x4000)!
        let nft = NftClient::open().expect("open NftClient for counters");
        let ts_counters = nft
            .dump_rule_counters(NFPROTO_INET, "tailscale_sim", "ts_post_verify")
            .expect("dump tailscale_sim counters");
        assert_eq!(ts_counters.len(), 4);
        let ts_subnet_pkts = ts_counters[0].packets;
        let combined_subnet_pkts = ts_counters[1].packets;
        let ts_bypass_pkts = ts_counters[2].packets;
        let combined_bypass_pkts = ts_counters[3].packets;
        assert!(ts_subnet_pkts > 0, "Tailscale 0x40000 subnet mark must survive");
        assert!(
            combined_subnet_pkts > 0,
            "Combined 0x44000 (subnet 0x40000 | RustKube 0x4000) must match live packets"
        );
        assert!(ts_bypass_pkts > 0, "Tailscale 0x80000 bypass mark must survive");
        assert!(
            combined_bypass_pkts > 0,
            "Combined 0x84000 (bypass 0x80000 | RustKube 0x4000) must match live packets"
        );

        let post_counters = ctrl
            .chain_counters("postrouting")
            .expect("dump rustkube_proxy postrouting counters");
        assert_eq!(post_counters.len(), 2);
        assert!(post_counters[0].packets > 0, "hairpin_v4 masquerade must fire");
        assert!(post_counters[1].packets > 0, "fwmark 0x4000 masquerade must fire");

        // 9. `remove_service` actually removes Service, stops DNAT, and prunes refcounted hairpin IP!
        let ops_rm = ctrl
            .remove_service(&single_tcp)
            .expect("remove_service single_tcp");
        assert!(ops_rm > 0);
        assert!(!ctrl.has_service(&single_tcp));
        // `ep2.ip` was ONLY still referenced by `single_tcp` (via `ep2b`), so refcount drops to 0!
        assert_eq!(
            ctrl.hairpin_refcount(ep2.ip),
            0,
            "removing last Service referencing ep2.ip must prune @hairpin_v4"
        );
        let after_rm = http_get_from_netns_timeout(
            &proxy_path,
            SocketAddrV4::new(single_tcp.cluster_ip, 80),
            Duration::from_millis(350),
        );
        assert!(
            after_rm.is_err(),
            "removed Service must stop DNATing, got {after_rm:?}"
        );

        // 10. Post-commit state preservation on failed commit:
        //     Delete the kernel table out from under `ctrl` so subsequent commits fail with ENOENT,
        //     and verify `ctrl`'s local `installed` map and `hairpin_refcount` stay UNCHANGED!
        let ep1_refs_before = ctrl.hairpin_refcount(ep1.ip);
        let svc_count_before = ctrl.installed_service_count();
        let mut del_external = NftBatch::new();
        del_external
            .delete_table(NFPROTO_INET, RUSTKUBE_TABLE)
            .expect("queue external DELTABLE");
        nft.commit(del_external)
            .expect("delete table behind ctrl");

        assert!(
            ctrl.upsert_service(&ServiceSpec {
                key: hairpin_tcp,
                backends: vec![ep2],
            })
            .is_err(),
            "upsert against deleted table must fail"
        );
        assert!(ctrl.has_service(&hairpin_tcp));
        assert_eq!(ctrl.installed_service_count(), svc_count_before);
        assert_eq!(ctrl.hairpin_refcount(ep1.ip), ep1_refs_before);
        assert_eq!(ctrl.hairpin_refcount(ep2.ip), 0);

        assert!(
            ctrl.remove_service(&hairpin_tcp).is_err(),
            "remove against deleted table must fail"
        );
        assert!(ctrl.has_service(&hairpin_tcp));
        assert_eq!(ctrl.hairpin_refcount(ep1.ip), ep1_refs_before);

        eprintln!(
            "MEASURED_NFT_FWMARK: ts_0x40000_pkts={ts_subnet_pkts} combined_0x44000_pkts={combined_subnet_pkts} ts_0x80000_pkts={ts_bypass_pkts} combined_0x84000_pkts={combined_bypass_pkts} rk_hairpin_pkts={} rk_masq_0x4000_pkts={} tcp_reject_pkts={} udp_reject_pkts={} swap_netlink_ops={ops_swap} m2m_ops={ops_m2m}",
            post_counters[0].packets,
            post_counters[1].packets,
            rej_counters[0].packets,
            rej_counters[1].packets,
        );

        // 11. Re-bootstrap and clean atomic teardown leaves `tailscale_sim` intact!
        ctrl.bootstrap().expect("re-bootstrap before teardown");
        ctrl.teardown().expect("teardown inet rustkube_proxy");
        let remaining = nft.list_tables(NFPROTO_INET).expect("list inet tables");
        assert!(!remaining.iter().any(|t| t == RUSTKUBE_TABLE));
        assert!(remaining.iter().any(|t| t == "tailscale_sim"));
        Ok(())
    })
    .expect("node_ns nft E2E");
}

#[test]
fn e2e_tailscale_1280_mtu_and_rtax_mtu_large_transfer() {
    if !require_e2e_or_skip("e2e_tailscale_1280_mtu_and_rtax_mtu_large_transfer") {
        return;
    }
    let _lock = E2E_SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let topo = SpikeTopology::create("mtu-1280");

    // Bootstrap node_ns proxy (with SYN-only MSS clamp rules on `tailscale0`).
    let cluster_svc = ServiceKey {
        cluster_ip: Ipv4Addr::new(10, 96, 0, 44),
        proto: Protocol::Tcp,
        port: 8080,
    };
    run_in_netns(&topo.node_ns, move || {
        let mut ctrl = ProxyNftController::open().expect("open ctrl");
        ctrl.bootstrap().expect("bootstrap");
        ctrl.upsert_service(&ServiceSpec {
            key: cluster_svc,
            backends: vec![BackendEndpoint {
                ip: Ipv4Addr::new(10, 244, 2, 2),
                port: 8080,
            }],
        })
        .expect("upsert echo service");
        Ok(())
    })
    .expect("setup node_ns proxy");

    // 1. Direct wire-level TCP SYN/SYN-ACK MSS clamping proof (`1460 -> 1240`) with ZERO
    //    PMTUD ambiguity: set `tailnet_ns:eth0` temporarily to 1500 while `node_ns:tailscale0`
    //    stays 1280 and `backend2_ns:eth0` stays 1500 (no RTAX_MTU clamp). Both peers advertise
    //    MSS=1460 locally, so observing MSS=1240 on BOTH sides proves `mangle_forward` rewrote
    //    both SYN (`iifname tailscale0`) and SYN-ACK (`oifname tailscale0` via `rt tcpmss`)!
    let _be2_mss = BackendServers::spawn_tcp_responder(
        &topo.backend2_ns,
        SocketAddrV4::new(Ipv4Addr::new(10, 244, 3, 2), 8090),
        "mss-ok",
    );
    run_in_netns(&topo.tailnet_ns, || {
        rtnetlink::set_link_up("eth0", Some(1500)).expect("temporarily set tailnet eth0 MTU=1500");
        Ok(())
    })
    .expect("set tailnet MTU=1500");

    let syn_sniffer = spawn_tcp_mss_sniffer(
        &topo.backend2_ns,
        Ipv4Addr::new(100, 64, 0, 2),
        Ipv4Addr::new(10, 244, 3, 2),
        false,
    );
    let synack_sniffer = spawn_tcp_mss_sniffer(
        &topo.tailnet_ns,
        Ipv4Addr::new(10, 244, 3, 2),
        Ipv4Addr::new(100, 64, 0, 2),
        true,
    );

    let r_mss = http_get_from_netns(
        &topo.tailnet_ns,
        SocketAddrV4::new(Ipv4Addr::new(10, 244, 3, 2), 8090),
    )
    .expect("handshake across node_ns:tailscale0 for MSS clamp check");
    assert!(r_mss.ends_with("mss-ok"));

    let captured_syn_mss = syn_sniffer
        .join()
        .expect("join SYN sniffer")
        .expect("captured incoming SYN MSS at backend2_ns");
    let captured_synack_mss = synack_sniffer
        .join()
        .expect("join SYN-ACK sniffer")
        .expect("captured incoming SYN-ACK MSS at tailnet_ns");
    assert_eq!(
        captured_syn_mss, TAILSCALE_IPV4_MSS,
        "iifname tailscale0 must clamp SYN MSS from 1460 -> 1240, got {captured_syn_mss}"
    );
    assert_eq!(
        captured_synack_mss, TAILSCALE_IPV4_MSS,
        "oifname tailscale0 (rt tcpmss) must clamp SYN-ACK MSS from 1460 -> 1240, got {captured_synack_mss}"
    );

    // Restore tailnet_ns:eth0 device MTU back to 1280 for realistic Tailscale TUN transfer.
    run_in_netns(&topo.tailnet_ns, || {
        rtnetlink::set_link_up("eth0", Some(TAILSCALE_MTU)).expect("restore tailnet MTU=1280");
        Ok(())
    })
    .expect("restore tailnet MTU=1280");

    // 2. Apply ADR-023 per-route RTAX_MTU=1280 using `rk-cni` on both pods while
    //    keeping pod `veth` device MTU at 1500 (preserving intra-node GSO/GRO).
    let clamped_proxy =
        clamp_routes_mtu_in_netns(&topo.proxy_pod_ns, TAILSCALE_MTU).expect("clamp proxy pod");
    let clamped_be1 =
        clamp_routes_mtu_in_netns(&topo.backend1_ns, TAILSCALE_MTU).expect("clamp backend1");
    assert!(clamped_proxy >= 1);
    assert!(clamped_be1 >= 1);

    let ts_link = get_link_info_in_netns(&topo.node_ns, TAILSCALE_IFACE)
        .expect("get tailscale0 info")
        .expect("tailscale0 exists");
    assert_eq!(ts_link.mtu, Some(1280));

    for (name, ns) in [
        ("proxy_pod", &topo.proxy_pod_ns),
        ("backend1", &topo.backend1_ns),
    ] {
        let link = get_link_info_in_netns(ns, "eth0")
            .expect("get eth0 info")
            .expect("eth0 exists");
        assert_eq!(link.mtu, Some(1500), "{name} eth0 dev MTU must remain 1500");
        let routes = list_routes_in_netns(ns).expect("list routes");
        let default_route = routes
            .iter()
            .find(|r| r.dst_len == 0)
            .expect("default route exists");
        assert_eq!(default_route.mtu, Some(1280));
    }

    let _echo = BackendServers::spawn_tcp_echo(
        &topo.backend1_ns,
        SocketAddrV4::new(Ipv4Addr::new(10, 244, 2, 2), 8080),
    );

    run_in_netns(&topo.proxy_pod_ns, move || {
        install_proxy_pod_dnat_table(
            Ipv4Addr::new(10, 244, 1, 2),
            9000,
            Protocol::Tcp,
            cluster_svc.cluster_ip,
            cluster_svc.port,
        )
        .expect("install proxy pod DNAT");
        Ok(())
    })
    .expect("setup proxy pod DNAT");

    // 3. Stream 64 KiB with DF forced ON (`IP_PMTUDISC_DO`) across both paths.
    const PAYLOAD_LEN: usize = 65_536;
    let payload: Vec<u8> = (0..PAYLOAD_LEN)
        .map(|i| ((i * 31 + 7) & 0xff) as u8)
        .collect();
    let expected = payload.clone();

    let echoed = run_in_netns(&topo.tailnet_ns, move || {
        let mut stream = TcpStream::connect_timeout(
            &SocketAddrV4::new(Ipv4Addr::new(10, 244, 1, 2), 9000).into(),
            Duration::from_secs(3),
        )
        .expect("connect across 1280-MTU tailscale0");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        sockopt::set_ip_mtu_discover(&stream, sockopt::Ipv4PathMtuDiscovery::DO)
            .expect("set IP_PMTUDISC_DO");

        let mut writer = stream.try_clone().expect("clone TcpStream");
        let write_handle = thread::spawn(move || {
            writer.write_all(&payload).expect("write 64KiB payload");
            drop(writer.shutdown(std::net::Shutdown::Write));
        });

        let mut received = Vec::with_capacity(PAYLOAD_LEN);
        stream.read_to_end(&mut received).expect("read 64KiB echo");
        write_handle.join().expect("writer thread");
        Ok(received)
    })
    .expect("run 64KiB 1280-MTU transfer");
    assert_eq!(echoed, expected);

    let payload2: Vec<u8> = (0..PAYLOAD_LEN)
        .map(|i| ((i * 17 + 3) & 0xff) as u8)
        .collect();
    let expected2 = payload2.clone();
    let echoed2 = run_in_netns(&topo.proxy_pod_ns, move || {
        let mut stream = TcpStream::connect_timeout(
            &SocketAddrV4::new(cluster_svc.cluster_ip, cluster_svc.port).into(),
            Duration::from_secs(3),
        )
        .expect("proxy pod connect to ClusterIP");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        sockopt::set_ip_mtu_discover(&stream, sockopt::Ipv4PathMtuDiscovery::DO)
            .expect("set IP_PMTUDISC_DO");
        let mut writer = stream.try_clone().expect("clone TcpStream");
        let write_handle = thread::spawn(move || {
            writer.write_all(&payload2).expect("write 64KiB payload");
            drop(writer.shutdown(std::net::Shutdown::Write));
        });
        let mut received = Vec::with_capacity(PAYLOAD_LEN);
        stream.read_to_end(&mut received).expect("read 64KiB echo");
        write_handle.join().expect("writer thread");
        Ok(received)
    })
    .expect("pod-to-ClusterIP 64KiB transfer");
    assert_eq!(echoed2, expected2);

    // 4. Assert BOTH `oif` and `iif` SYN-only MSS clamp counters fired!
    let mss_counters = run_in_netns(&topo.node_ns, || {
        let nft = NftClient::open().expect("open NftClient");
        Ok(nft
            .dump_rule_counters(NFPROTO_INET, RUSTKUBE_TABLE, "mangle_forward")
            .expect("dump mangle_forward counters"))
    })
    .expect("read mangle_forward counters");
    assert_eq!(mss_counters.len(), 2);
    assert!(
        mss_counters[0].packets > 0 && mss_counters[1].packets > 0,
        "BOTH oif and iif SYN-only MSS clamp rules must match live SYN packets: {mss_counters:?}"
    );
    eprintln!(
        "MEASURED_MTU_1280: tailscale0_dev_mtu=1280 pod_veth_dev_mtu=1500 pod_rtax_mtu=1280 wire_syn_mss={captured_syn_mss} wire_synack_mss={captured_synack_mss} payload_bytes={PAYLOAD_LEN} mss_oif_syn_pkts={} mss_iif_syn_pkts={}",
        mss_counters[0].packets, mss_counters[1].packets
    );
}

struct CgroupRestoreGuard {
    original_procs_path: PathBuf,
    pid: u32,
}

impl CgroupRestoreGuard {
    fn move_self_into(target_cgroup: &Path) -> Self {
        let cg_raw = fs::read_to_string("/proc/self/cgroup").expect("read /proc/self/cgroup");
        let rel = cg_raw
            .lines()
            .find_map(|line| line.strip_prefix("0::"))
            .unwrap_or("/")
            .trim_start_matches('/');
        let original_dir = Path::new("/sys/fs/cgroup").join(rel);
        let original_procs_path = original_dir.join("cgroup.procs");
        let pid = std::process::id();
        fs::write(target_cgroup.join("cgroup.procs"), format!("{pid}\n"))
            .expect("move self into test cgroup");
        Self {
            original_procs_path,
            pid,
        }
    }
}

impl Drop for CgroupRestoreGuard {
    fn drop(&mut self) {
        drop(fs::write(
            &self.original_procs_path,
            format!("{}\n", self.pid),
        ));
    }
}

#[test]
fn e2e_bpf_sk_storage_budget_and_hybrid_coexistence() {
    if !require_e2e_or_skip("e2e_bpf_sk_storage_budget_and_hybrid_coexistence") {
        return;
    }
    let _lock = E2E_SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let bpftool = find_bpftool().expect("find working bpftool binary");
    let features = probe_kernel_bpf_features(&bpftool).expect("probe kernel BPF features");
    assert!(features.sk_storage_map);
    assert!(features.hash_map);
    assert!(features.lru_hash_map);
    assert!(features.percpu_array_map);
    assert!(features.cgroup_sock_addr_prog);

    let bpf = LiveBpfSocketLb::load_and_attach(
        bpftool,
        Path::new("/sys/fs/bpf"),
        Path::new("/sys/fs/cgroup"),
    )
    .expect("compile, load, and attach eBPF socket-LB probe");
    let owned_pin_dir = bpf.pin_dir().to_path_buf();
    let owned_cg_dir = bpf.cgroup_dir().to_path_buf();

    // 1a. Measure EMPTY map `bytes_memlock`.
    let empty_budget = bpf.measure_budget().expect("measure empty BPF map budget");
    assert!(empty_budget.all_expected_present);
    assert_eq!(empty_budget.maps.len(), 5);
    for m in &empty_budget.maps {
        eprintln!(
            "MEASURED_BPF_MAP_EMPTY: name={} type={} key={}B val={}B max={} flags=0x{:x} bytes_memlock={}",
            m.name, m.map_type, m.bytes_key, m.bytes_value, m.max_entries, m.flags, m.bytes_memlock
        );
    }
    let sk_map = empty_budget
        .maps
        .iter()
        .find(|m| m.name == "rk_revnat_sk")
        .expect("rk_revnat_sk present");
    assert_eq!(sk_map.map_type, "sk_storage");
    assert_eq!(sk_map.flags & BPF_F_NO_PREALLOC, BPF_F_NO_PREALLOC);

    // 1b. Populate realistic target homelab/single-node density (128 Services + 256 overflow
    //     endpoints = 384 entries) BEFORE gating against ADR-023's `< 0.35 MiB` budget!
    bpf.populate_synthetic_cluster(128, 256)
        .expect("populate 128 Services + 256 endpoints in BPF maps");
    let populated_budget = bpf
        .measure_budget()
        .expect("measure populated BPF map budget");
    assert!(populated_budget.all_expected_present);
    assert!(
        populated_budget.total_bytes_memlock > empty_budget.total_bytes_memlock,
        "populating NO_PREALLOC maps must increase bytes_memlock ({} vs {})",
        populated_budget.total_bytes_memlock,
        empty_budget.total_bytes_memlock
    );
    for m in &populated_budget.maps {
        eprintln!(
            "MEASURED_BPF_MAP_POP128_256: name={} bytes_memlock={}",
            m.name, m.bytes_memlock
        );
    }
    eprintln!(
        "MEASURED_BPF_BUDGET: empty_bytes={} ({:.4} MiB) pop_128svc_256ep_bytes={} ({:.4} MiB) adr023_target={} adr024_gate={}",
        empty_budget.total_bytes_memlock,
        empty_budget.total_bytes_memlock as f64 / (1024.0 * 1024.0),
        populated_budget.total_bytes_memlock,
        populated_budget.total_bytes_memlock as f64 / (1024.0 * 1024.0),
        ADR023_TARGET_BPF_MEMLOCK_BYTES,
        ADR024_HARD_GATE_BPF_MEMLOCK_BYTES,
    );
    assert!(
        populated_budget.within_adr023_target,
        "Populated BPF maps (128 svc + 256 ep) = {} B must stay < ADR-023 target {} B (0.35 MiB)",
        populated_budget.total_bytes_memlock, ADR023_TARGET_BPF_MEMLOCK_BYTES
    );
    assert!(populated_budget.within_adr024_gate);

    // 2. Prove live `cgroup/connect4` + `cgroup/sendmsg4` + `BPF_MAP_TYPE_SK_STORAGE` rewrite!
    //    Keep TCP server running for TWO connections (initial proof + negative-control proof).
    let tcp_listener = TcpListener::bind("127.0.0.1:0").expect("bind local TCP backend");
    let tcp_port = tcp_listener.local_addr().unwrap().port();
    let tcp_srv = thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((mut s, _)) = tcp_listener.accept() {
                drop(s.write_all(b"bpf-fast-path-ok"));
            }
        }
    });

    let udp_listener = UdpSocket::bind("127.0.0.1:0").expect("bind local UDP backend");
    let udp_port = udp_listener.local_addr().unwrap().port();
    let udp_srv = thread::spawn(move || {
        let mut buf = [0u8; 64];
        if let Ok((n, peer)) = udp_listener.recv_from(&mut buf) {
            drop(udp_listener.send_to(&buf[..n], peer));
        }
    });

    let vip = Ipv4Addr::new(10, 96, 0, 77);
    bpf.upsert_service_v4(
        vip,
        8080,
        Protocol::Tcp as u8,
        Ipv4Addr::LOCALHOST,
        tcp_port,
    )
    .expect("upsert TCP VIP in rk_svc_v4");
    bpf.upsert_service_v4(
        vip,
        8081,
        Protocol::Udp as u8,
        Ipv4Addr::LOCALHOST,
        udp_port,
    )
    .expect("upsert UDP VIP in rk_svc_v4");

    {
        let _cg_guard = CgroupRestoreGuard::move_self_into(bpf.cgroup_dir());

        let mut stream = TcpStream::connect_timeout(
            &SocketAddrV4::new(vip, 8080).into(),
            Duration::from_secs(3),
        )
        .expect("cgroup/connect4 rewrite to local TCP backend");
        assert_eq!(
            stream.peer_addr().unwrap(),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, tcp_port).into()
        );
        let mut body = String::new();
        stream.read_to_string(&mut body).unwrap();
        assert_eq!(body, "bpf-fast-path-ok");

        let udp_cli = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp_cli
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        udp_cli
            .send_to(b"udp-bpf", SocketAddrV4::new(vip, 8081))
            .unwrap();
        let mut ubuf = [0u8; 64];
        let (n, _) = udp_cli.recv_from(&mut ubuf).expect("recv UDP via sendmsg4");
        assert_eq!(&ubuf[..n], b"udp-bpf");
    }

    udp_srv.join().unwrap();

    let stats_after_local = bpf
        .read_stats()
        .expect("read rk_stats after local fast-path");
    assert!(stats_after_local.connect4_hits >= 1);
    assert!(stats_after_local.sendmsg4_hits >= 1);
    assert!(stats_after_local.sk_storage_writes >= 2);
    assert_eq!(stats_after_local.sk_storage_failures, 0);

    // 3. Non-tautological hybrid coexistence proof (positive + negative control):
    //    ClusterIP `10.96.0.77:8080` IS present in `rk_svc_v4`.
    //    * Forwarded packet via Tailscale proxy-pod in-netns DNAT hits `inet rustkube_proxy`
    //      nftables (reaches "nft-fallback-backend") WITHOUT incrementing `connect4_hits`.
    //    * Negative control: deleting `inet rustkube_proxy` while BPF stays attached causes
    //      the forwarded path to FAIL, while a host-local socket in the cgroup STILL hits
    //      `cgroup/connect4` and reaches "bpf-fast-path-ok"!
    let topo = SpikeTopology::create("bpf-coexist");
    let _be1 = BackendServers::spawn_tcp_responder(
        &topo.backend1_ns,
        SocketAddrV4::new(Ipv4Addr::new(10, 244, 2, 2), 8080),
        "nft-fallback-backend",
    );
    let co_svc = ServiceKey {
        cluster_ip: vip,
        proto: Protocol::Tcp,
        port: 8080,
    };
    run_in_netns(&topo.node_ns, move || {
        let mut ctrl = ProxyNftController::open().expect("open ctrl");
        ctrl.bootstrap().expect("bootstrap");
        ctrl.upsert_service(&ServiceSpec {
            key: co_svc,
            backends: vec![BackendEndpoint {
                ip: Ipv4Addr::new(10, 244, 2, 2),
                port: 8080,
            }],
        })
        .expect("upsert co_svc");
        Ok(())
    })
    .expect("setup node_ns");

    run_in_netns(&topo.proxy_pod_ns, move || {
        install_proxy_pod_dnat_table(
            Ipv4Addr::new(10, 244, 1, 2),
            9000,
            Protocol::Tcp,
            co_svc.cluster_ip,
            co_svc.port,
        )
        .expect("install proxy pod DNAT");
        Ok(())
    })
    .expect("setup proxy pod");

    {
        let _cg_guard = CgroupRestoreGuard::move_self_into(bpf.cgroup_dir());
        let resp = http_get_from_netns(
            &topo.tailnet_ns,
            SocketAddrV4::new(Ipv4Addr::new(10, 244, 1, 2), 9000),
        )
        .expect("tailnet -> proxy-pod DNAT -> ClusterIP while eBPF attached");
        assert!(resp.ends_with("nft-fallback-backend"), "got {resp:?}");
    }

    let stats_after_proxy = bpf.read_stats().expect("read rk_stats after proxy pod");
    assert_eq!(
        stats_after_proxy.connect4_hits, stats_after_local.connect4_hits,
        "forwarded proxy-pod DNAT traffic must bypass cgroup/connect4"
    );

    // Negative control: tear down nftables in `node_ns` while BPF remains attached!
    run_in_netns(&topo.node_ns, || {
        let nft = NftClient::open().expect("open nft");
        let mut batch = NftBatch::new();
        batch
            .delete_table(NFPROTO_INET, RUSTKUBE_TABLE)
            .expect("queue DELTABLE");
        nft.commit(batch).expect("delete rustkube_proxy table");
        Ok(())
    })
    .expect("teardown node_ns nft table for negative control");

    {
        let _cg_guard = CgroupRestoreGuard::move_self_into(bpf.cgroup_dir());
        let neg_res = http_get_from_netns_timeout(
            &topo.tailnet_ns,
            SocketAddrV4::new(Ipv4Addr::new(10, 244, 1, 2), 9000),
            Duration::from_millis(350),
        );
        assert!(
            neg_res.is_err(),
            "negative control: forwarded path MUST fail once nftables table is removed, got {neg_res:?}"
        );

        // Meanwhile, host-local socket in cgroup STILL hits BPF `connect4` for 10.96.0.77:8080!
        let mut stream2 = TcpStream::connect_timeout(
            &SocketAddrV4::new(vip, 8080).into(),
            Duration::from_secs(3),
        )
        .expect("local BPF connect4 still works after nft table removal");
        let mut body2 = String::new();
        stream2.read_to_string(&mut body2).unwrap();
        assert_eq!(body2, "bpf-fast-path-ok");
    }

    tcp_srv.join().unwrap();

    let stats_after_neg = bpf
        .read_stats()
        .expect("read rk_stats after negative control");
    assert_eq!(
        stats_after_neg.connect4_hits,
        stats_after_proxy.connect4_hits + 1,
        "local socket in negative control must increment connect4_hits by 1"
    );

    // 4. Full-capacity scaling measurement (1,022 synthetic + 2 VIP = 1,024 Services in `rk_svc_v4`
    //    and 4,096 endpoints in `rk_ep_v4`) -> must remain well inside ADR-024's <= 2 MiB hard gate!
    bpf.populate_synthetic_cluster(1022, 4096)
        .expect("populate full capacity 1024 svc / 4096 ep");
    let full_budget = bpf
        .measure_budget()
        .expect("measure full-capacity BPF map budget");
    assert!(full_budget.all_expected_present);
    assert!(
        full_budget.within_adr024_gate,
        "Full-capacity BPF maps (1024 svc + 4096 ep) = {} B must stay <= ADR-024 2 MiB hard gate",
        full_budget.total_bytes_memlock
    );
    eprintln!(
        "MEASURED_BPF_FULL_1024_4096: total_bytes_memlock={} ({:.4} MiB) connect4_hits={} sendmsg4_hits={} sk_storage_writes={} negative_control_passed=true",
        full_budget.total_bytes_memlock,
        full_budget.total_bytes_memlock as f64 / (1024.0 * 1024.0),
        stats_after_neg.connect4_hits,
        stats_after_neg.sendmsg4_hits,
        stats_after_neg.sk_storage_writes,
    );

    // 5. Verify RAII Drop actually deletes BOTH owned bpffs pin dir AND cgroup v2 dir!
    drop(bpf);
    assert!(
        !owned_pin_dir.exists(),
        "owned bpffs pin dir must be removed on Drop: {}",
        owned_pin_dir.display()
    );
    assert!(
        !owned_cg_dir.exists(),
        "owned cgroup v2 dir must be removed on Drop: {}",
        owned_cg_dir.display()
    );
}
