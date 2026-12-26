//! `--insecure-registry` on worker nodes.

use super::*;

#[allow(clippy::unreachable)]
fn worker_registry(mode: &str, extra: &[&str]) -> RegistryConfig {
    let mut argv = args(&[mode, "k", "--node-name", "worker"]);
    argv.extend(args(extra));
    match parse_args(&argv) {
        Ok(AgentCommand::Run(cfg)) => cfg.registry_config().expect("validated registry"),
        other => unreachable!("unexpected parse result: {other:?}"),
    }
}

#[test]
fn insecure_registry_is_explicit_and_repeatable_in_both_worker_modes() {
    for mode in ["--kubeconfig", "--bootstrap-kubeconfig"] {
        let default = worker_registry(mode, &[]);
        assert!(default.insecure_registries.is_empty());
        assert!(default.allow_loopback_http_by_default);
        let cfg = worker_registry(
            mode,
            &[
                "--insecure-registry=localhost:1",
                "--insecure-registry",
                "127.0.0.1:65535",
                "--insecure-registry",
                "[::1]:8080",
                "--insecure-registry",
                "localhost:1",
            ],
        );
        assert_eq!(
            cfg.insecure_registries,
            ["localhost:1", "127.0.0.1:65535", "[::1]:8080"]
        );
    }
}

#[test]
fn insecure_registry_rejects_non_loopback_and_malformed_authorities() {
    for invalid in [
        "",
        "localhost",
        "localhost:",
        "localhost:0",
        "localhost:+1",
        "localhost:65536",
        "localhost:443/path",
        "http://localhost:80",
        "localhost.example:80",
        "0.0.0.0:80",
        "10.0.0.1:80",
        "user:registry-secret@127.0.0.1:80",
        "::1:80",
        "[::]:80",
    ] {
        let parsed = parse_args(&args(&[
            "--kubeconfig",
            "k",
            "--node-name",
            "worker",
            "--insecure-registry",
            invalid,
        ]));
        assert!(
            matches!(parsed, Err(e) if e.contains("--insecure-registry") && !e.contains("registry-secret")),
            "{invalid:?}"
        );
    }
}

#[tokio::test]
async fn insecure_registry_fetches_http_for_loopback_worker_authorities() {
    use rustkube_oci::{ImageReference, MEDIA_TYPE_OCI_MANIFEST_V1, RegistryClient};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let ip = addr.to_string();
    let localhost = format!("localhost:{}", addr.port());
    let other_port = format!("localhost:{}", if addr.port() == 1 { 2 } else { 1 });
    let manifest = r#"{
        "schemaVersion": 2,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "size": 2
        },
        "layers": []
    }"#;
    for (authority, selection, http) in [
        (&localhost, None, true),
        (&localhost, Some(&ip), true),
        (&localhost, Some(&other_port), true),
        (&localhost, Some(&localhost), true),
        (&ip, Some(&ip), true),
    ] {
        let image = ImageReference::parse(&format!("{authority}/demo:v1")).expect("image");
        let cfg = match selection {
            None => worker_registry("--kubeconfig", &[]),
            Some(host) => worker_registry("--kubeconfig", &["--insecure-registry", host]),
        };
        let client = RegistryClient::new(cfg).expect("registry client");
        let serve = async {
            let (mut stream, _) = listener.accept().await.expect("accept");
            if !http {
                // TLS handshake record. Closing here must fail the fetch.
                assert_eq!(stream.read_u8().await.expect("TLS record"), 0x16);
                return;
            }
            let mut lines = BufReader::new(&mut stream).lines();
            assert_eq!(
                lines.next_line().await.expect("request").as_deref(),
                Some("GET /v2/demo/manifests/v1 HTTP/1.1")
            );
            let mut saw_host = false;
            loop {
                let line = lines
                    .next_line()
                    .await
                    .expect("header")
                    .expect("end of headers");
                if line.is_empty() {
                    break;
                }
                saw_host |= line.eq_ignore_ascii_case(&format!("host: {authority}"));
            }
            assert!(saw_host, "expected the original Host header");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {MEDIA_TYPE_OCI_MANIFEST_V1}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{manifest}",
                manifest.len()
            );
            stream
                .write_all(response.as_bytes())
                .await
                .expect("respond");
        };
        let ((), result) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(serve, client.fetch_manifest(&image, None))
        })
        .await
        .expect("registry exchange timed out");
        if http {
            assert_eq!(
                result.expect("HTTP manifest").raw_bytes,
                manifest.as_bytes()
            );
        } else {
            assert!(result.is_err());
        }
    }
}
