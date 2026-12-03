# Go `moby/spdystream` interop harness

`main.go` drives upstream `github.com/moby/spdystream` v0.5.0 (the SPDY/3.1 stack inside
kubectl, client-go and the kubelet) against `rk-stream` in **both** roles. It is built and
driven by `../go_interop.rs`:

```sh
# from the workspace root, with Go ≥ 1.24 on PATH (fails instead of skipping when Go is missing)
RK_STREAM_REQUIRE_GO=1 cargo test -p rk-stream --test go_interop -- --nocapture
```

| Direction | Checks |
|---|---|
| Go client → rk-stream server | PING; 4 MiB echo (no Go-side flow control); 64 concurrent streams; 1 MiB server→client + FIN; kubectl-style port-forward (`streamType`/`port`/`requestID`, error stream half-closed); server `RST_STREAM`; server-initiated stream mirrored by Go |
| rk-stream client → Go server | 4 MiB echo; 64 concurrent streams with multi-value headers; 1 MiB bulk; port-forward paired by `requestID` on the Go side; `RST_STREAM(REFUSED_STREAM)`; Go-initiated PING and 300 KB Go-initiated stream echoed by rk-stream |

Manual use: `go run . server` prints `LISTENING <addr>`; `go run . client <addr>` dials an
rk-stream server. Every check prints `OK <name>`; failures print `FAIL …` and exit 1.
