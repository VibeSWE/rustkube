//! KMS v2 plugin client: upstream `v2` protobuf messages over a pluggable
//! [`KmsTransport`] with strict per-call deadlines.
//!
//! [`proto`] is a hand-rolled, allocation-light codec for the six messages of
//! `k8s.io/kms/apis/v2/api.proto` (`StatusRequest/Response`, `EncryptRequest/Response`,
//! `DecryptRequest/Response`, field numbers identical to upstream), so no `prost`/
//! `tonic` enters the daemon (ADR-020). The built-in [`crate::UnixSocketTransport`]
//! carries them as genuine gRPC over HTTP/2 on a Unix socket
//! (`/v2.KeyManagementService/{Status,Encrypt,Decrypt}`, see
//! [`KmsMethod::grpc_path`]), so unmodified upstream KMS v2 plugins work as-is.

use std::time::Duration;

use zeroize::Zeroizing;

use crate::envelope::{Annotations, check_dek_source, check_key_id, validate_annotations};
use crate::error::KmsError;
use crate::kms::{KmsEncryptResponse, KmsProvider, KmsStatus};

/// Default per-call deadline (upstream kube-apiserver uses 3 s for KMS v2).
pub const DEFAULT_KMS_TIMEOUT: Duration = Duration::from_secs(3);

/// The three KMS v2 RPCs.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum KmsMethod {
    /// `Status`.
    Status,
    /// `Encrypt`.
    Encrypt,
    /// `Decrypt`.
    Decrypt,
}

impl KmsMethod {
    /// Upstream gRPC method path.
    #[must_use]
    pub const fn grpc_path(self) -> &'static str {
        match self {
            Self::Status => "/v2.KeyManagementService/Status",
            Self::Encrypt => "/v2.KeyManagementService/Encrypt",
            Self::Decrypt => "/v2.KeyManagementService/Decrypt",
        }
    }

    /// Parses an upstream gRPC method path.
    #[must_use]
    pub fn from_grpc_path(path: &str) -> Option<Self> {
        [Self::Status, Self::Encrypt, Self::Decrypt]
            .into_iter()
            .find(|m| m.grpc_path() == path)
    }
}

/// Carries one encoded KMS v2 request to the plugin and returns the encoded response.
///
/// Implementations must give up after `timeout` (one absolute deadline covering
/// connect, every write and every read) with [`crate::KmsErrorKind::Timeout`], map
/// connection failures to [`crate::KmsErrorKind::ProviderUnavailable`], never put text received from the
/// plugin into an error, and hand back the response in a zeroize-on-drop buffer (a
/// `Decrypt` response carries an unwrapped DEK seed).
pub trait KmsTransport: Send + Sync {
    /// Performs one unary call.
    fn call(
        &self,
        method: KmsMethod,
        request: &[u8],
        timeout: Duration,
    ) -> Result<Zeroizing<Vec<u8>>, KmsError>;
}

/// A [`KmsProvider`] speaking KMS v2 over any [`KmsTransport`].
#[derive(Debug)]
pub struct KmsV2Client<T> {
    transport: T,
    timeout: Duration,
}

impl<T: KmsTransport> KmsV2Client<T> {
    /// Client with a per-call `timeout`.
    pub fn new(transport: T, timeout: Duration) -> Self {
        Self { transport, timeout }
    }

    /// The underlying transport.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// `Status` + [`KmsStatus::check`]: the `kms-providers` health check.
    pub fn health_check(&self) -> Result<KmsStatus, KmsError> {
        let s = self.status()?;
        s.check()?;
        Ok(s)
    }
}

impl<T: KmsTransport> KmsProvider for KmsV2Client<T> {
    fn status(&self) -> Result<KmsStatus, KmsError> {
        let resp = self.transport.call(KmsMethod::Status, &[], self.timeout)?;
        proto::decode_status_response(&resp)
    }

    fn encrypt(&self, uid: &str, plaintext: &[u8]) -> Result<KmsEncryptResponse, KmsError> {
        let req = proto::encode_encrypt_request(plaintext, uid);
        let resp = self
            .transport
            .call(KmsMethod::Encrypt, &req, self.timeout)?;
        let out = proto::decode_encrypt_response(&resp)?;
        check_key_id(&out.key_id)?;
        check_dek_source(&out.ciphertext)?;
        validate_annotations(
            out.annotations
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_slice())),
        )?;
        Ok(out)
    }

    fn decrypt(
        &self,
        uid: &str,
        ciphertext: &[u8],
        key_id: &str,
        annotations: &Annotations,
    ) -> Result<Zeroizing<Vec<u8>>, KmsError> {
        let req = proto::encode_decrypt_request(ciphertext, uid, key_id, annotations);
        let resp = self
            .transport
            .call(KmsMethod::Decrypt, &req, self.timeout)?;
        proto::decode_decrypt_response(&resp)
    }
}

/// Upstream `k8s.io/kms/apis/v2` protobuf messages (proto3 wire format).
pub mod proto {
    use zeroize::Zeroizing;

    use crate::envelope::{AnnotationBudget, Annotations};
    use crate::error::{KmsError, KmsErrorKind, err};
    use crate::kms::{KmsEncryptResponse, KmsStatus};

    /// Decoded `DecryptRequest`.
    #[derive(Debug, Default)]
    pub struct DecryptRequest {
        /// Field 1: wrapped DEK seed.
        pub ciphertext: Vec<u8>,
        /// Field 2: request UID.
        pub uid: String,
        /// Field 3: KEK id.
        pub key_id: String,
        /// Field 4: annotations map.
        pub annotations: Annotations,
    }

    const WT_VARINT: u8 = 0;
    const WT_I64: u8 = 1;
    const WT_LEN: u8 = 2;
    const WT_I32: u8 = 5;

    #[cold]
    #[inline(never)]
    fn bad(detail: &'static str) -> KmsError {
        err(KmsErrorKind::ProtocolError, detail)
    }

    fn put_varint(out: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            out.push((v & 0x7f) as u8 | 0x80);
            v >>= 7;
        }
        out.push((v & 0x7f) as u8);
    }

    fn put_bytes(out: &mut Vec<u8>, field: u8, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        put_varint(out, (u64::from(field) << 3) | u64::from(WT_LEN));
        put_varint(out, data.len() as u64);
        out.extend_from_slice(data);
    }

    fn put_map(out: &mut Vec<u8>, field: u8, map: &Annotations) {
        for (k, v) in map {
            let mut entry = Vec::with_capacity(k.len() + v.len() + 8);
            put_bytes(&mut entry, 1, k.as_bytes());
            put_bytes(&mut entry, 2, v);
            put_varint(out, (u64::from(field) << 3) | u64::from(WT_LEN));
            put_varint(out, entry.len() as u64);
            out.extend_from_slice(&entry);
        }
    }

    fn get_varint(buf: &mut &[u8]) -> Result<u64, KmsError> {
        let mut v: u64 = 0;
        for shift in (0..64).step_by(7) {
            let (&b, rest) = buf.split_first().ok_or_else(|| bad("truncated varint"))?;
            *buf = rest;
            v |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(bad("varint overflow"))
    }

    fn take<'a>(buf: &mut &'a [u8], n: u64) -> Result<&'a [u8], KmsError> {
        let n = usize::try_from(n).map_err(|_err| bad("length overflow"))?;
        let (head, rest) = buf
            .split_at_checked(n)
            .ok_or_else(|| bad("truncated field"))?;
        *buf = rest;
        Ok(head)
    }

    /// Calls `f(field, bytes)` for every length-delimited field; skips scalar fields.
    fn for_each_len_field<'a>(
        mut buf: &'a [u8],
        mut f: impl FnMut(u64, &'a [u8]) -> Result<(), KmsError>,
    ) -> Result<(), KmsError> {
        while !buf.is_empty() {
            let tag = get_varint(&mut buf)?;
            let field = tag >> 3;
            if field == 0 {
                return Err(bad("field number 0"));
            }
            match (tag & 0x7) as u8 {
                WT_VARINT => {
                    get_varint(&mut buf)?;
                }
                WT_I64 => {
                    take(&mut buf, 8)?;
                }
                WT_I32 => {
                    take(&mut buf, 4)?;
                }
                WT_LEN => {
                    let n = get_varint(&mut buf)?;
                    f(field, take(&mut buf, n)?)?;
                }
                _ => return Err(bad("unsupported wire type")),
            }
        }
        Ok(())
    }

    /// Exact-capacity copy into a zeroize-on-drop buffer (no reallocation can leave an
    /// unwiped copy of secret bytes behind).
    fn zeroizing_copy(data: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(data.len()));
        v.extend_from_slice(data);
        v
    }

    fn utf8(b: &[u8]) -> Result<String, KmsError> {
        core::str::from_utf8(b)
            .map(str::to_owned)
            .map_err(|_err| bad("string field is not UTF-8"))
    }

    /// Decodes one `map<string, bytes>` entry and inserts it into `map` only after it
    /// passed `budget` (FQDN key, entry cap, exact 32 KiB key + value total): nothing is
    /// allocated or inserted for an entry that would exceed the budget.
    fn decode_map_entry(
        raw: &[u8],
        map: &mut Annotations,
        budget: &mut AnnotationBudget,
    ) -> Result<(), KmsError> {
        let mut k: &[u8] = &[];
        let mut v: &[u8] = &[];
        for_each_len_field(raw, |field, data| {
            match field {
                1 => k = data,
                2 => v = data,
                _ => {}
            }
            Ok(())
        })?;
        let k = core::str::from_utf8(k).map_err(|_err| bad("string field is not UTF-8"))?;
        budget.charge(k, v).map_err(bad)?;
        map.insert(k.to_owned(), v.to_vec());
        Ok(())
    }

    /// Encodes a `StatusResponse`.
    #[must_use]
    pub fn encode_status_response(s: &KmsStatus) -> Vec<u8> {
        let mut out = Vec::new();
        put_bytes(&mut out, 1, s.version.as_bytes());
        put_bytes(&mut out, 2, s.healthz.as_bytes());
        put_bytes(&mut out, 3, s.key_id.as_bytes());
        out
    }

    /// Decodes a `StatusResponse`.
    pub fn decode_status_response(buf: &[u8]) -> Result<KmsStatus, KmsError> {
        let mut s = KmsStatus::default();
        for_each_len_field(buf, |field, data| {
            match field {
                1 => s.version = utf8(data)?,
                2 => s.healthz = utf8(data)?,
                3 => s.key_id = utf8(data)?,
                _ => {}
            }
            Ok(())
        })?;
        Ok(s)
    }

    /// Encodes an `EncryptRequest` (zeroized on drop: it carries the DEK seed).
    #[must_use]
    pub fn encode_encrypt_request(plaintext: &[u8], uid: &str) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(plaintext.len() + uid.len() + 8));
        put_bytes(&mut out, 1, plaintext);
        put_bytes(&mut out, 2, uid.as_bytes());
        out
    }

    /// Decodes an `EncryptRequest` into `(plaintext, uid)`.
    pub fn decode_encrypt_request(buf: &[u8]) -> Result<(Zeroizing<Vec<u8>>, String), KmsError> {
        let mut pt = Zeroizing::new(Vec::new());
        let mut uid = String::new();
        for_each_len_field(buf, |field, data| {
            match field {
                1 => pt = zeroizing_copy(data),
                2 => uid = utf8(data)?,
                _ => {}
            }
            Ok(())
        })?;
        Ok((pt, uid))
    }

    /// Encodes an `EncryptResponse`.
    #[must_use]
    pub fn encode_encrypt_response(r: &KmsEncryptResponse) -> Vec<u8> {
        let mut out = Vec::with_capacity(r.ciphertext.len() + r.key_id.len() + 8);
        put_bytes(&mut out, 1, &r.ciphertext);
        put_bytes(&mut out, 2, r.key_id.as_bytes());
        put_map(&mut out, 3, &r.annotations);
        out
    }

    /// Decodes an `EncryptResponse` (a **new** wrap). Annotation entries are validated
    /// (FQDN key, at most [`crate::envelope::MAX_ANNOTATION_COUNT`] entries, exact
    /// 32 KiB key + value total) one by one **before** they are inserted into the map.
    pub fn decode_encrypt_response(buf: &[u8]) -> Result<KmsEncryptResponse, KmsError> {
        let mut r = KmsEncryptResponse::default();
        let mut budget = AnnotationBudget::new_write();
        for_each_len_field(buf, |field, data| {
            match field {
                1 => data.clone_into(&mut r.ciphertext),
                2 => r.key_id = utf8(data)?,
                3 => decode_map_entry(data, &mut r.annotations, &mut budget)?,
                _ => {}
            }
            Ok(())
        })?;
        Ok(r)
    }

    /// Encodes a `DecryptRequest`.
    #[must_use]
    pub fn encode_decrypt_request(
        ciphertext: &[u8],
        uid: &str,
        key_id: &str,
        annotations: &Annotations,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(ciphertext.len() + uid.len() + key_id.len() + 16);
        put_bytes(&mut out, 1, ciphertext);
        put_bytes(&mut out, 2, uid.as_bytes());
        put_bytes(&mut out, 3, key_id.as_bytes());
        put_map(&mut out, 4, annotations);
        out
    }

    /// Decodes a `DecryptRequest` (for an already stored envelope). Annotation entries
    /// are validated (FQDN key, exact 32 KiB key + value total) before insertion, with
    /// **no** entry-count cap, so every readable stored envelope can be decrypted.
    pub fn decode_decrypt_request(buf: &[u8]) -> Result<DecryptRequest, KmsError> {
        let mut r = DecryptRequest::default();
        let mut budget = AnnotationBudget::stored();
        for_each_len_field(buf, |field, data| {
            match field {
                1 => data.clone_into(&mut r.ciphertext),
                2 => r.uid = utf8(data)?,
                3 => r.key_id = utf8(data)?,
                4 => decode_map_entry(data, &mut r.annotations, &mut budget)?,
                _ => {}
            }
            Ok(())
        })?;
        Ok(r)
    }

    /// Encodes a `DecryptResponse` (zeroized on drop).
    #[must_use]
    pub fn encode_decrypt_response(plaintext: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(plaintext.len() + 4));
        put_bytes(&mut out, 1, plaintext);
        out
    }

    /// Decodes a `DecryptResponse`.
    pub fn decode_decrypt_response(buf: &[u8]) -> Result<Zeroizing<Vec<u8>>, KmsError> {
        let mut pt = Zeroizing::new(Vec::new());
        for_each_len_field(buf, |field, data| {
            if field == 1 {
                pt = zeroizing_copy(data);
            }
            Ok(())
        })?;
        Ok(pt)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn messages_roundtrip_and_match_upstream_field_numbers() {
            let s = KmsStatus::ok("key-v1");
            let enc = encode_status_response(&s);
            // field 1 (version), wire type 2, len 2, "v2"
            assert_eq!(&enc[..4], &[0x0a, 0x02, b'v', b'2']);
            assert_eq!(decode_status_response(&enc).unwrap(), s);

            let (pt, uid) = decode_encrypt_request(&encode_encrypt_request(b"seed", "u1")).unwrap();
            assert_eq!((pt.as_slice(), uid.as_str()), (&b"seed"[..], "u1"));

            let mut ann = Annotations::new();
            ann.insert("v.kms.example.io".into(), b"1".to_vec());
            let er = KmsEncryptResponse {
                ciphertext: vec![1, 2, 3],
                key_id: "kid".into(),
                annotations: ann.clone(),
            };
            assert_eq!(
                decode_encrypt_response(&encode_encrypt_response(&er)).unwrap(),
                er
            );
            let dr = decode_decrypt_request(&encode_decrypt_request(&[9; 300], "u", "kid", &ann))
                .unwrap();
            assert_eq!(dr.ciphertext, vec![9; 300]);
            assert_eq!((dr.uid.as_str(), dr.key_id.as_str()), ("u", "kid"));
            assert_eq!(dr.annotations, ann);
            assert_eq!(
                decode_decrypt_response(&encode_decrypt_response(b"x"))
                    .unwrap()
                    .as_slice(),
                b"x"
            );
            // P2.10: unwrapped secrets land in exact-capacity zeroizing buffers.
            let seed = decode_decrypt_response(&encode_decrypt_response(&[7; 32])).unwrap();
            assert_eq!((seed.len(), seed.capacity()), (32, 32));
            let (pt, _) = decode_encrypt_request(&encode_encrypt_request(&[7; 32], "u")).unwrap();
            assert_eq!((pt.len(), pt.capacity()), (32, 32));
            // Unknown scalar fields are skipped; truncation fails closed.
            let mut with_unknown = vec![0x78, 0x01]; // field 15 varint 1
            with_unknown.extend_from_slice(&enc);
            assert_eq!(decode_status_response(&with_unknown).unwrap(), s);
            assert!(decode_status_response(&enc[..enc.len() - 1]).is_err());
            assert!(decode_status_response(&[0x0b]).is_err());
        }

        /// Astra R3 P2-11: `EncryptResponse` annotations are budget-checked entry by
        /// entry before insertion: non-FQDN keys, > 1024 entries or > 32 KiB of key +
        /// value bytes fail with `ProtocolError`; exactly 32 KiB passes. A
        /// `DecryptRequest` (stored envelope) has no count cap (Astra R4 P2-6).
        #[test]
        fn encrypt_response_annotations_are_checked_before_insert() {
            use crate::envelope::{MAX_ANNOTATION_COUNT, MAX_ANNOTATIONS_LEN};
            fn entry(out: &mut Vec<u8>, k: &[u8], v: &[u8]) {
                let mut e = Vec::new();
                put_bytes(&mut e, 1, k);
                put_bytes(&mut e, 2, v);
                put_varint(out, (3 << 3) | u64::from(WT_LEN));
                put_varint(out, e.len() as u64);
                out.extend_from_slice(&e);
            }
            let head = || {
                let mut out = Vec::new();
                put_bytes(&mut out, 1, &[1, 2, 3]);
                put_bytes(&mut out, 2, b"kid");
                out
            };
            // Non-FQDN key: rejected on the first entry.
            let mut bad_key = head();
            for _ in 0..100_000 {
                entry(&mut bad_key, b"NOT_FQDN", b"");
            }
            let e = decode_encrypt_response(&bad_key).unwrap_err();
            assert_eq!(e.kind(), KmsErrorKind::ProtocolError);
            assert!(e.detail().contains("fully qualified"), "{e}");
            // Too many distinct tiny entries: rejected by the entry cap.
            let mut many = head();
            for i in 0..=MAX_ANNOTATION_COUNT {
                entry(&mut many, format!("a{i}.io").as_bytes(), b"");
            }
            let e = decode_encrypt_response(&many).unwrap_err();
            assert_eq!(e.kind(), KmsErrorKind::ProtocolError);
            assert!(e.detail().contains("1024"), "{e}");
            // The same entries in a DecryptRequest (a stored envelope) decode.
            let mut ann = Annotations::new();
            for i in 0..=MAX_ANNOTATION_COUNT {
                ann.insert(format!("a{i}.io"), Vec::new());
            }
            let req = encode_decrypt_request(&[1, 2, 3], "uid", "kid", &ann);
            assert_eq!(decode_decrypt_request(&req).unwrap().annotations, ann);
            // A flood of duplicates of one key is charged per wire entry too.
            let mut dup = head();
            for _ in 0..100_000 {
                entry(&mut dup, b"a.io", b"");
            }
            assert!(decode_encrypt_response(&dup).is_err());
            // Exactly 32 KiB of key + value bytes passes; one byte more fails.
            let sized = |total: usize| {
                let mut out = head();
                let k = b"big.example.com";
                entry(&mut out, k, &vec![b'v'; total - k.len()]);
                out
            };
            let ok = decode_encrypt_response(&sized(MAX_ANNOTATIONS_LEN)).unwrap();
            assert_eq!(ok.annotations.len(), 1);
            let e = decode_encrypt_response(&sized(MAX_ANNOTATIONS_LEN + 1)).unwrap_err();
            assert_eq!(e.kind(), KmsErrorKind::ProtocolError);
            assert!(e.detail().contains("32 KiB"), "{e}");
        }
    }
}
