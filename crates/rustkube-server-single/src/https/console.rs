//! Single-file SPA on the public portion of the main HTTPS listener.

use std::sync::LazyLock;

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use rk_apiserver::httpcache;

use super::ResBody;

static INDEX: &[u8] = include_bytes!("../../../../console/dist/index.html");
static ETAG: LazyLock<(String, HeaderValue)> = LazyLock::new(|| {
    let hash = httpcache::sha512_hex(INDEX);
    let quoted = HeaderValue::from_str(&httpcache::quoted(&hash))
        .unwrap_or_else(|_| HeaderValue::from_static("\"\""));
    (hash, quoted)
});

const CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
                   img-src data:; font-src data:; connect-src 'self'; base-uri 'self'; \
                   form-action 'none'; frame-ancestors 'none'";

/// Match the literal mount point before validating SPA segments. Invalid paths
/// stay with the API router. No path ever selects a file or a content type.
pub(super) fn is_path(path: &str) -> bool {
    path == "/console"
        || (path.starts_with("/console/")
            && rk_wire::url::decode_path(path, &mut Vec::new()).is_ok())
}

pub(super) fn response<B>(req: &Request<B>) -> Response<ResBody> {
    let mut resp = Response::new(ResBody::Full(None));
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        *resp.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        resp.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return resp;
    }

    let (hash, etag) = &*ETAG;
    let headers = resp.headers_mut();
    headers.insert(header::ETAG, etag.clone());
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if req
        .headers()
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .any(|value| {
            value
                .to_str()
                .is_ok_and(|line| httpcache::if_none_match(line, hash))
        })
    {
        *resp.status_mut() = StatusCode::NOT_MODIFIED;
        return resp;
    }

    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(INDEX.len()));
    if req.method() == Method::GET {
        *resp.body_mut() = ResBody::Full(Some(Bytes::from_static(INDEX)));
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_valid_console_paths_get_the_embedded_app() {
        for path in [
            "/console",
            "/console/",
            "/console/pods/default/web",
            "/console/a%20b",
        ] {
            assert!(is_path(path), "{path}");
            let req = Request::get(path).body(()).unwrap();
            let resp = response(&req);
            assert_eq!(resp.status(), StatusCode::OK);
            assert!(matches!(resp.body(), ResBody::Full(Some(b)) if b.as_ref() == INDEX));
        }
        for path in [
            "/",
            "/api",
            "/apis",
            "/metrics",
            "/readyz",
            "/console-api",
            "/console/../api",
            "/console/%2e%2E/api",
            "/console/%2fapi",
            "/%63onsole",
        ] {
            assert!(!is_path(path), "{path}");
        }
    }

    #[test]
    fn head_has_get_headers_and_no_body() {
        let get = response(&Request::get("/console/").body(()).unwrap());
        let head = response(&Request::head("/console/").body(()).unwrap());
        assert_eq!(head.status(), StatusCode::OK);
        assert!(matches!(head.body(), ResBody::Full(None)));
        let headers = head.headers();
        assert_eq!(headers, get.headers());
        assert_eq!(
            headers.get(header::CONTENT_LENGTH).unwrap(),
            &HeaderValue::from(INDEX.len())
        );
        assert_eq!(
            headers.get(header::CONTENT_TYPE).unwrap(),
            "text/html; charset=utf-8"
        );
        assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), "no-cache");
        assert_eq!(
            headers.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert_eq!(headers.get(header::REFERRER_POLICY).unwrap(), "no-referrer");
        let csp = headers
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap();
        for rule in [
            "default-src 'none'",
            "script-src 'unsafe-inline'",
            "style-src 'unsafe-inline'",
            "connect-src 'self'",
            "frame-ancestors 'none'",
        ] {
            assert!(csp.contains(rule), "{rule}");
        }
    }

    #[test]
    fn conditional_get_and_head_revalidate_the_embedded_bytes() {
        let tag = httpcache::quoted(&httpcache::sha512_hex(INDEX));
        for method in [Method::GET, Method::HEAD] {
            let req = Request::builder()
                .method(method)
                .uri("/console/")
                .header(header::IF_NONE_MATCH, format!("W/{tag}"))
                .body(())
                .unwrap();
            let resp = response(&req);
            assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
            assert_eq!(resp.headers().get(header::ETAG).unwrap(), &tag);
            assert!(matches!(resp.body(), ResBody::Full(None)));
        }
    }

    #[test]
    fn post_is_rejected_before_cache_validation() {
        let req = Request::post("/console/")
            .header(header::IF_NONE_MATCH, "*")
            .body(())
            .unwrap();
        let resp = response(&req);
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(resp.headers().get(header::ALLOW).unwrap(), "GET, HEAD");
        assert!(matches!(resp.body(), ResBody::Full(None)));
    }
}
