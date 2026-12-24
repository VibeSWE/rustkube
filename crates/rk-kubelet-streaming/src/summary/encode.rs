//! Upstream `stats/v1alpha1` JSON encoder for [`Summary`].

use core::fmt::Write;

use super::{
    ContainerStats, CpuStats, FsStats, InterfaceStats, IoStats, MAX_SMALL_FILE_BYTES,
    MAX_SUMMARY_BYTES, MemoryStats, NetworkStats, NodeStats, PodStats, PsiData, PsiStats, Summary,
    SummaryError, SummaryOptions,
};

/// `secs` (Unix) as RFC 3339 UTC seconds, `2006-01-02T15:04:05Z` (how
/// `metav1.Time` marshals).
pub fn write_rfc3339(out: &mut impl Write, secs: i64) {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    // Howard Hinnant's `civil_from_days`.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let _w = write!(
        out,
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        sod / 3_600,
        sod % 3_600 / 60,
        sod % 60
    );
}

/// The encoder's output buffer with a hard byte ceiling enforced on EVERY
/// append: an append that would take the buffer past `max` is dropped and
/// the overflow remembered, so the buffer never grows past `max` (however
/// large a single pod or string is) and the encoder stops at the next check.
pub(super) struct Capped {
    pub(super) buf: String,
    pub(super) max: usize,
    pub(super) over: bool,
}

impl Capped {
    pub(super) fn push_str(&mut self, s: &str) {
        if self.over || self.buf.len().saturating_add(s.len()) > self.max {
            self.over = true;
            return;
        }
        self.buf.push_str(s);
    }

    fn push(&mut self, c: char) {
        let mut tmp = [0u8; 4];
        self.push_str(c.encode_utf8(&mut tmp));
    }
}

impl Write for Capped {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.push_str(s);
        if self.over {
            Err(core::fmt::Error)
        } else {
            Ok(())
        }
    }
}

fn write_json_str(out: &mut Capped, s: &str) {
    out.push('"');
    for c in s.chars() {
        if out.over {
            return;
        }
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // Go's encoding/json escapes these for HTML safety; so do we.
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            c if u32::from(c) < 0x20 => {
                let _w = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// A JSON object being written: keys in call order, commas managed.
struct Obj<'a> {
    out: &'a mut Capped,
    first: bool,
}

impl<'a> Obj<'a> {
    fn open(out: &'a mut Capped) -> Self {
        out.push('{');
        Self { out, first: true }
    }

    fn key(&mut self, k: &str) -> &mut Capped {
        if !self.first {
            self.out.push(',');
        }
        self.first = false;
        self.out.push('"');
        self.out.push_str(k);
        self.out.push_str("\":");
        &mut *self.out
    }

    fn string(&mut self, k: &str, v: &str) {
        write_json_str(self.key(k), v);
    }

    fn time(&mut self, k: &str, v: Option<i64>) {
        let out = self.key(k);
        match v {
            Some(s) => {
                out.push('"');
                write_rfc3339(out, s);
                out.push('"');
            }
            None => out.push_str("null"),
        }
    }

    fn u64(&mut self, k: &str, v: Option<u64>) {
        if let Some(v) = v {
            let _w = write!(self.key(k), "{v}");
        }
    }

    fn f64(&mut self, k: &str, v: f64) {
        let clean = if v.is_finite() && v != 0.0 { v } else { 0.0 };
        let _w = write!(self.key(k), "{clean}");
    }

    fn close(self) {
        self.out.push('}');
    }
}

fn encode_psi_data(out: &mut Capped, d: &PsiData) {
    let mut j = Obj::open(out);
    j.u64("total", Some(d.total));
    j.f64("avg10", d.avg10);
    j.f64("avg60", d.avg60);
    j.f64("avg300", d.avg300);
    j.close();
}

fn encode_psi(o: &mut Obj<'_>, psi: Option<&PsiStats>) {
    let Some(p) = psi else { return };
    let mut j = Obj::open(o.key("psi"));
    encode_psi_data(j.key("full"), &p.full);
    encode_psi_data(j.key("some"), &p.some);
    j.close();
}

fn encode_io(o: &mut Obj<'_>, io: Option<&IoStats>) {
    let Some(io) = io else { return };
    let mut j = Obj::open(o.key("io"));
    j.time("time", Some(io.time));
    encode_psi(&mut j, io.psi.as_ref());
    j.close();
}

fn encode_cpu(o: &mut Obj<'_>, k: &str, cpu: Option<&CpuStats>) {
    let Some(c) = cpu else { return };
    let mut j = Obj::open(o.key(k));
    j.time("time", Some(c.time));
    j.u64("usageNanoCores", c.usage_nano_cores);
    j.u64("usageCoreNanoSeconds", c.usage_core_nano_seconds);
    encode_psi(&mut j, c.psi.as_ref());
    j.close();
}

fn encode_memory(o: &mut Obj<'_>, k: &str, mem: Option<&MemoryStats>) {
    let Some(m) = mem else { return };
    let mut j = Obj::open(o.key(k));
    j.time("time", Some(m.time));
    j.u64("availableBytes", m.available_bytes);
    j.u64("usageBytes", m.usage_bytes);
    j.u64("workingSetBytes", m.working_set_bytes);
    j.u64("rssBytes", m.rss_bytes);
    j.u64("pageFaults", m.page_faults);
    j.u64("majorPageFaults", m.major_page_faults);
    encode_psi(&mut j, m.psi.as_ref());
    j.close();
}

fn encode_fs_fields(j: &mut Obj<'_>, f: &FsStats) {
    j.time("time", Some(f.time));
    j.u64("availableBytes", f.available_bytes);
    j.u64("capacityBytes", f.capacity_bytes);
    j.u64("usedBytes", f.used_bytes);
    j.u64("inodesFree", f.inodes_free);
    j.u64("inodes", f.inodes);
    j.u64("inodesUsed", f.inodes_used);
}

fn encode_fs(o: &mut Obj<'_>, k: &str, fs: Option<&FsStats>) {
    let Some(f) = fs else { return };
    let mut j = Obj::open(o.key(k));
    encode_fs_fields(&mut j, f);
    j.close();
}

fn encode_iface_fields(j: &mut Obj<'_>, i: &InterfaceStats) {
    j.string("name", &i.name);
    j.u64("rxBytes", i.rx_bytes);
    j.u64("rxErrors", i.rx_errors);
    j.u64("txBytes", i.tx_bytes);
    j.u64("txErrors", i.tx_errors);
}

fn encode_network(o: &mut Obj<'_>, net: Option<&NetworkStats>) {
    let Some(n) = net else { return };
    let mut j = Obj::open(o.key("network"));
    j.time("time", Some(n.time));
    encode_iface_fields(&mut j, &n.default);
    if !n.interfaces.is_empty() {
        let out = j.key("interfaces");
        out.push('[');
        for (i, iface) in n.interfaces.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let mut e = Obj::open(out);
            encode_iface_fields(&mut e, iface);
            e.close();
        }
        out.push(']');
    }
    j.close();
}

fn encode_container(out: &mut Capped, c: &ContainerStats, opts: SummaryOptions) {
    let mut j = Obj::open(out);
    j.string("name", &c.name);
    j.time("startTime", c.start_time);
    encode_cpu(&mut j, "cpu", c.cpu.as_ref());
    encode_memory(&mut j, "memory", c.memory.as_ref());
    if !opts.only_cpu_and_memory {
        encode_io(&mut j, c.io.as_ref());
        encode_fs(&mut j, "rootfs", c.rootfs.as_ref());
        encode_fs(&mut j, "logs", c.logs.as_ref());
    }
    j.close();
}

fn encode_containers(out: &mut Capped, containers: &[ContainerStats], opts: SummaryOptions) {
    out.push('[');
    for (i, c) in containers.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        encode_container(out, c, opts);
    }
    out.push(']');
}

pub(super) fn encode_pod(out: &mut Capped, p: &PodStats, opts: SummaryOptions) {
    let mut j = Obj::open(out);
    {
        let mut r = Obj::open(j.key("podRef"));
        r.string("name", &p.pod_ref.name);
        r.string("namespace", &p.pod_ref.namespace);
        r.string("uid", &p.pod_ref.uid);
        r.close();
    }
    j.time("startTime", p.start_time);
    encode_containers(j.key("containers"), &p.containers, opts);
    encode_cpu(&mut j, "cpu", p.cpu.as_ref());
    encode_memory(&mut j, "memory", p.memory.as_ref());
    if !opts.only_cpu_and_memory {
        encode_io(&mut j, p.io.as_ref());
        encode_network(&mut j, p.network.as_ref());
        if !p.volume.is_empty() {
            let out = j.key("volume");
            out.push('[');
            for (i, v) in p.volume.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let mut e = Obj::open(out);
                encode_fs_fields(&mut e, &v.fs);
                e.string("name", &v.name);
                e.close();
            }
            out.push(']');
        }
        encode_fs(&mut j, "ephemeral-storage", p.ephemeral_storage.as_ref());
        if let Some(n) = p.process_count {
            let mut ps = Obj::open(j.key("process_stats"));
            ps.u64("process_count", Some(n));
            ps.close();
        }
    }
    j.close();
}

fn encode_node(out: &mut Capped, n: &NodeStats, opts: SummaryOptions) {
    let mut j = Obj::open(out);
    j.string("nodeName", &n.node_name);
    if !n.system_containers.is_empty() {
        encode_containers(j.key("systemContainers"), &n.system_containers, opts);
    }
    j.time("startTime", n.start_time);
    encode_cpu(&mut j, "cpu", n.cpu.as_ref());
    encode_memory(&mut j, "memory", n.memory.as_ref());
    if !opts.only_cpu_and_memory {
        encode_io(&mut j, n.io.as_ref());
        encode_network(&mut j, n.network.as_ref());
        encode_fs(&mut j, "fs", n.fs.as_ref());
        if let Some(rt) = &n.runtime {
            let mut r = Obj::open(j.key("runtime"));
            encode_fs(&mut r, "imageFs", rt.image_fs.as_ref());
            encode_fs(&mut r, "containerFs", rt.container_fs.as_ref());
            r.close();
        }
        if let Some(rl) = &n.rlimit {
            let mut r = Obj::open(j.key("rlimit"));
            r.time("time", Some(rl.time));
            r.u64("maxpid", rl.max_pid);
            r.u64("curproc", rl.cur_proc);
            r.close();
        }
    }
    j.close();
}

/// Encode `summary` as upstream `stats/v1alpha1` JSON into `out` (cleared
/// first), at most [`MAX_SUMMARY_BYTES`].
///
/// # Errors
/// [`SummaryError::TooLarge`] (`out` cleared) past the ceiling.
pub fn encode_summary(
    summary: &Summary,
    opts: SummaryOptions,
    out: &mut String,
) -> Result<(), SummaryError> {
    encode_summary_within(summary, opts, out, MAX_SUMMARY_BYTES)
}

/// [`encode_summary`] with an explicit byte ceiling, enforced on every
/// append (escaped strings included): the buffer never grows past
/// `max_bytes`, and encoding stops at the first pod that does not fit.
///
/// # Errors
/// [`SummaryError::TooLarge`] (`out` cleared) past `max_bytes`.
pub fn encode_summary_within(
    summary: &Summary,
    opts: SummaryOptions,
    out: &mut String,
    max_bytes: usize,
) -> Result<(), SummaryError> {
    out.clear();
    let mut sink = Capped {
        buf: core::mem::take(out),
        max: max_bytes,
        over: false,
    };
    encode_into(&mut sink, summary, opts);
    if sink.over {
        sink.buf.clear();
        sink.buf.shrink_to(MAX_SMALL_FILE_BYTES);
        *out = sink.buf;
        return Err(SummaryError::TooLarge);
    }
    *out = sink.buf;
    Ok(())
}

fn encode_into(sink: &mut Capped, summary: &Summary, opts: SummaryOptions) {
    let mut j = Obj::open(sink);
    encode_node(j.key("node"), &summary.node, opts);
    let pods = j.key("pods");
    pods.push('[');
    for (i, p) in summary.pods.iter().enumerate() {
        if pods.over {
            return;
        }
        if i > 0 {
            pods.push(',');
        }
        encode_pod(pods, p, opts);
    }
    pods.push(']');
    j.close();
}
