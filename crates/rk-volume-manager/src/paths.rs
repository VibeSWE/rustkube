//! Upstream-compatible kubelet volume directory layout.
//!
//! ```text
//! <root>/pods/<podUID>/volumes/<plugin~name>/<volume>                 built-in volume dir
//! <root>/pods/<podUID>/volumes/kubernetes.io~csi/<volume>/mount       CSI publish target
//! <root>/pods/<podUID>/volumes/kubernetes.io~csi/<volume>/vol_data.json
//! <root>/plugins/kubernetes.io/csi/<driver>/<sha256(volumeHandle)>/globalmount
//! <root>/plugins/kubernetes.io/csi/<driver>/<sha256(volumeHandle)>/vol_data.json
//! ```

use std::path::{Path, PathBuf};

use crate::error::{Error, ErrorKind, Result};
use crate::types::{PodUid, VolumePlugin};

/// Journal file name (upstream `vol_data.json`).
pub const VOL_DATA_FILE: &str = "vol_data.json";
/// Temp file of the atomic journal write.
pub const VOL_DATA_TMP_FILE: &str = ".vol_data.json.tmp";
/// CSI per-pod publish target leaf.
pub const CSI_MOUNT_DIR: &str = "mount";
/// CSI global staging leaf.
pub const CSI_GLOBAL_MOUNT_DIR: &str = "globalmount";

/// Validates a single path component used in kubelet-owned paths.
///
/// # Errors
/// [`ErrorKind::InvalidSpec`] for empty, `.`/`..`, `/`- or NUL-containing,
/// or over-long (> 255 bytes) names.
pub fn validate_component(what: &str, name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.len() > 255
        || name.contains('/')
        || name.contains('\0')
    {
        return Err(Error::new(
            ErrorKind::InvalidSpec,
            format!("invalid {what} {name:?}: must be a single path component"),
        ));
    }
    Ok(())
}

/// Kubelet root and derived paths. `root` should be canonical so paths
/// compare equal with `/proc/self/mountinfo` entries.
#[derive(Clone, Debug)]
pub struct KubeletPaths {
    root: PathBuf,
}

impl KubeletPaths {
    /// Layout under `root` (`/var/lib/kubelet`).
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `<root>/pods`.
    #[must_use]
    pub fn pods_dir(&self) -> PathBuf {
        self.root.join("pods")
    }

    /// `pods/<uid>/volumes` relative to root.
    #[must_use]
    pub fn rel_pod_volumes_dir(&self, pod: &PodUid) -> String {
        format!("pods/{}/volumes", pod.as_str())
    }

    /// `<root>/pods/<uid>/volumes`.
    #[must_use]
    pub fn pod_volumes_dir(&self, pod: &PodUid) -> PathBuf {
        self.root.join(self.rel_pod_volumes_dir(pod))
    }

    /// `pods/<uid>/volumes/<plugin~dir>` relative to root.
    #[must_use]
    pub fn rel_pod_plugin_dir(&self, pod: &PodUid, plugin: VolumePlugin) -> String {
        format!("pods/{}/volumes/{}", pod.as_str(), plugin.dir_name())
    }

    /// `<root>/pods/<uid>/volumes/<plugin~dir>/<name>`.
    #[must_use]
    pub fn pod_volume_dir(&self, pod: &PodUid, plugin: VolumePlugin, name: &str) -> PathBuf {
        self.root
            .join(self.rel_pod_plugin_dir(pod, plugin))
            .join(name)
    }

    /// CSI publish target `.../kubernetes.io~csi/<name>/mount`.
    #[must_use]
    pub fn csi_publish_target(&self, pod: &PodUid, name: &str) -> PathBuf {
        self.pod_volume_dir(pod, VolumePlugin::Csi, name)
            .join(CSI_MOUNT_DIR)
    }

    /// `plugins/kubernetes.io/csi/<driver>` relative to root.
    #[must_use]
    pub fn rel_csi_driver_dir(&self, driver: &str) -> String {
        format!("plugins/kubernetes.io/csi/{driver}")
    }

    /// `plugins/kubernetes.io/csi/<driver>/<sha256(handle)>` relative to root.
    #[must_use]
    pub fn rel_csi_global_dir(&self, driver: &str, volume_handle: &str) -> String {
        format!(
            "plugins/kubernetes.io/csi/{driver}/{}",
            sha256_hex(volume_handle.as_bytes())
        )
    }

    /// `<root>/plugins/kubernetes.io/csi/<driver>/<sha256(handle)>`.
    #[must_use]
    pub fn csi_global_dir(&self, driver: &str, volume_handle: &str) -> PathBuf {
        self.root
            .join(self.rel_csi_global_dir(driver, volume_handle))
    }

    /// Global staging path `.../<sha256(handle)>/globalmount`.
    #[must_use]
    pub fn csi_staging_path(&self, driver: &str, volume_handle: &str) -> PathBuf {
        self.csi_global_dir(driver, volume_handle)
            .join(CSI_GLOBAL_MOUNT_DIR)
    }

    /// `<root>/plugins/kubernetes.io/csi`.
    #[must_use]
    pub fn csi_plugins_dir(&self) -> PathBuf {
        self.root.join("plugins/kubernetes.io/csi")
    }

    /// Path of `abs` relative to the root, if beneath it.
    #[must_use]
    pub fn relative<'a>(&self, abs: &'a Path) -> Option<&'a Path> {
        abs.strip_prefix(&self.root).ok()
    }
}

const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// SHA-256 message schedule (FIPS 180-4 §6.2.2 step 1).
// BCE: `w` is `[u32; 64]` and `i` spans `16..64`, so every `i - k` (`k <= 16`) is in bounds.
#[allow(clippy::indexing_slicing)]
fn sha256_schedule(w: &mut [u32; 64]) {
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
}

fn sha256_block(state: &mut [u32; 8], block: &[u8]) {
    let mut w = [0u32; 64];
    for (wi, chunk) in w.iter_mut().zip(block.chunks_exact(4)) {
        if let [b0, b1, b2, b3] = *chunk {
            *wi = u32::from_be_bytes([b0, b1, b2, b3]);
        }
    }
    sha256_schedule(&mut w);
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for (&k, &wi) in K.iter().zip(w.iter()) {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(k)
            .wrapping_add(wi);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

/// Streaming SHA-256 hasher (dependency-free, cold-path).
pub(crate) struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    pub(crate) const fn new() -> Self {
        Self {
            state: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = need.min(data.len());
            if let (Some(dst), Some(src)) = (
                self.buf.get_mut(self.buf_len..self.buf_len + take),
                data.get(..take),
            ) {
                dst.copy_from_slice(src);
            }
            self.buf_len += take;
            data = data.get(take..).unwrap_or(&[]);
            if self.buf_len == 64 {
                sha256_block(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }
        let chunks = data.chunks_exact(64);
        let rem = chunks.remainder();
        for block in chunks {
            sha256_block(&mut self.state, block);
        }
        if !rem.is_empty() {
            if let Some(dst) = self.buf.get_mut(..rem.len()) {
                dst.copy_from_slice(rem);
            }
            self.buf_len = rem.len();
        }
    }

    pub(crate) fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        let zeros = [0u8; 64];
        if self.buf_len > 56 {
            let pad = 64 - self.buf_len;
            self.update(zeros.get(..pad).unwrap_or(&[]));
        }
        let pad = 56 - self.buf_len;
        self.update(zeros.get(..pad).unwrap_or(&[]));
        self.update(&bit_len.to_be_bytes());
        debug_assert_eq!(self.buf_len, 0);
        let mut out = [0u8; 32];
        for (dst, word) in out.chunks_exact_mut(4).zip(self.state) {
            dst.copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Lower-case hex SHA-256 (upstream names CSI global dirs
/// `sha256(volumeHandle)`); a tiny dependency-free implementation for the
/// cold path.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(b & 0xf), 16).unwrap_or('0'));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn layout() {
        let p = KubeletPaths::new("/var/lib/kubelet");
        let uid = PodUid::new("u1").unwrap();
        assert_eq!(
            p.csi_publish_target(&uid, "data"),
            Path::new("/var/lib/kubelet/pods/u1/volumes/kubernetes.io~csi/data/mount")
        );
        assert_eq!(
            p.pod_volume_dir(&uid, VolumePlugin::EmptyDir, "cache"),
            Path::new("/var/lib/kubelet/pods/u1/volumes/kubernetes.io~empty-dir/cache")
        );
        assert!(
            p.csi_staging_path("d.csi", "h")
                .ends_with("plugins/kubernetes.io/csi/d.csi/aaa9402664f1a41f40ebbc52c9993eb66aeb366602958fdfaa283b71e64db123/globalmount")
        );
        assert!(validate_component("driver", "a/b").is_err());
        assert!(validate_component("driver", "..").is_err());
        assert!(validate_component("driver", "ok.csi.io").is_ok());
    }
}
