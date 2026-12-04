// Command spdystream-interop exercises rk-stream against upstream Go
// github.com/moby/spdystream — the SPDY/3.1 implementation used by kubectl,
// client-go and the kubelet — in both roles.
//
//	spdystream-interop client <host:port>   Go client  → rk-stream server
//	spdystream-interop server               Go server  ← rk-stream client (prints "LISTENING <addr>")
//
// Every check prints one "OK <name>" line; any failure prints "FAIL ..." and exits 1.
// Driven by crates/rk-stream/tests/go_interop.rs; runnable by hand as well.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/moby/spdystream"
)

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i * 7 % 253)
	}
	return b
}

func fail(format string, args ...any) {
	fmt.Printf("FAIL "+format+"\n", args...)
	os.Exit(1)
}

func ok(name string) { fmt.Printf("OK %s\n", name) }

func hdr(kv ...string) http.Header {
	h := http.Header{}
	for i := 0; i+1 < len(kv); i += 2 {
		h.Add(kv[i], kv[i+1])
	}
	return h
}

// mirror replies and echoes a stream until EOF, then half-closes.
func mirror(s *spdystream.Stream) {
	if err := s.SendReply(hdr("x-go", "mirror"), false); err != nil {
		fmt.Printf("FAIL mirror reply: %v\n", err)
		return
	}
	go func() {
		io.Copy(s, s)
		s.Close()
	}()
}

func main() {
	if len(os.Args) < 2 {
		fail("usage: spdystream-interop client <addr> | server")
	}
	switch os.Args[1] {
	case "client":
		runClient(os.Args[2])
	case "server":
		runServer()
	default:
		fail("unknown mode %q", os.Args[1])
	}
}

// ---------------------------------------------------------------------------
// Go client → rk-stream server
// ---------------------------------------------------------------------------

func runClient(addr string) {
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		fail("dial: %v", err)
	}
	sc, err := spdystream.NewConnection(conn, false)
	if err != nil {
		fail("new connection: %v", err)
	}
	// Streams the Rust server opens towards us are mirrored.
	go sc.Serve(mirror)

	if _, err := sc.Ping(); err != nil {
		fail("ping: %v", err)
	}
	ok("client-ping")

	open := func(h http.Header) *spdystream.Stream {
		s, err := sc.CreateStream(h, nil, false)
		if err != nil {
			fail("create stream %v: %v", h, err)
		}
		if err := s.WaitTimeout(10 * time.Second); err != nil {
			fail("wait reply %v: %v", h, err)
		}
		return s
	}

	// 1. Large bidirectional echo (exceeds every SPDY window; spdystream has no flow
	//    control, so this also proves rk-stream's TCP-backpressure path).
	{
		s := open(hdr("streamtype", "echo", "x-multi", "a", "x-multi", "b"))
		payload := pattern(4<<20 + 17)
		var got bytes.Buffer
		done := make(chan error, 1)
		go func() { _, err := io.Copy(&got, s); done <- err }()
		for off := 0; off < len(payload); off += 32 * 1024 {
			end := off + 32*1024
			if end > len(payload) {
				end = len(payload)
			}
			if _, err := s.Write(payload[off:end]); err != nil {
				fail("echo write: %v", err)
			}
		}
		if err := s.Close(); err != nil {
			fail("echo close: %v", err)
		}
		select {
		case err := <-done:
			if err != nil {
				fail("echo read: %v", err)
			}
		case <-time.After(60 * time.Second):
			fail("echo timed out after %d bytes", got.Len())
		}
		if !bytes.Equal(got.Bytes(), payload) {
			fail("echo mismatch: got %d bytes, want %d", got.Len(), len(payload))
		}
		ok("client-echo-4MiB")
	}

	// 2. Many concurrent streams (header compression context shared across all).
	{
		var wg sync.WaitGroup
		errs := make(chan error, 64)
		for i := 0; i < 64; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				s, err := sc.CreateStream(hdr("streamtype", "echo", "x-index", fmt.Sprint(i)), nil, false)
				if err != nil {
					errs <- err
					return
				}
				if err := s.WaitTimeout(10 * time.Second); err != nil {
					errs <- err
					return
				}
				msg := []byte(strings.Repeat(fmt.Sprintf("stream-%d;", i), 50))
				s.Write(msg)
				s.Close()
				got, err := io.ReadAll(s)
				if err != nil || !bytes.Equal(got, msg) {
					errs <- fmt.Errorf("stream %d: err=%v got %d bytes", i, err, len(got))
				}
			}(i)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			fail("concurrent: %v", err)
		}
		ok("client-64-concurrent-streams")
	}

	// 3. Server → client bulk (stdout-like) with FIN.
	{
		s := open(hdr("streamtype", "stdout"))
		s.Close()
		got, err := io.ReadAll(s)
		if err != nil || !bytes.Equal(got, pattern(1<<20)) {
			fail("stdout: err=%v len=%d", err, len(got))
		}
		ok("client-server-to-client-1MiB")
	}

	// 4. kubectl-style port-forward: error stream (half-closed at once), data stream.
	for _, pf := range []struct{ port, id string }{{"8080", "0"}, {"5432", "1"}} {
		errStream := open(hdr("streamType", "error", "port", pf.port, "requestID", pf.id))
		errStream.Close()
		data := open(hdr("streamType", "data", "port", pf.port, "requestID", pf.id))
		data.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
		data.Close()
		got, err := io.ReadAll(data)
		want := fmt.Sprintf("rk:%s:%s:GET / HTTP/1.0\r\n\r\n", pf.port, pf.id)
		if err != nil || string(got) != want {
			fail("portforward data: err=%v got %q want %q", err, got, want)
		}
		msg, err := io.ReadAll(errStream)
		if err != nil || string(msg) != "" {
			fail("portforward error stream: err=%v msg=%q", err, msg)
		}
	}
	ok("client-portforward")

	// 5. Server resets a stream: reads end, writes are rejected locally afterwards.
	{
		s := open(hdr("streamtype", "reset-me"))
		got, err := io.ReadAll(s)
		if err != nil || len(got) != 0 {
			fail("reset: err=%v got=%q", err, got)
		}
		ok("client-observes-rst")
	}

	// 6. Ask the server to open a stream towards us (mirrored by sc.Serve handler).
	{
		s := open(hdr("streamtype", "push"))
		s.Close()
		got, err := io.ReadAll(s)
		if err != nil || string(got) != "push-ok" {
			fail("push: err=%v got %q", err, got)
		}
		ok("client-accepts-server-stream")
	}

	if _, err := sc.Ping(); err != nil {
		fail("final ping: %v", err)
	}
	// Bound the wait for stream cleanup; spdystream waits forever by default.
	sc.SetCloseTimeout(10 * time.Second)
	if err := sc.CloseWait(); err != nil && !errors.Is(err, net.ErrClosed) {
		fmt.Printf("note: close: %v\n", err)
	}
	fmt.Println("GO-CLIENT OK")
}

// ---------------------------------------------------------------------------
// rk-stream client → Go server
// ---------------------------------------------------------------------------

func runServer() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fail("listen: %v", err)
	}
	fmt.Printf("LISTENING %s\n", ln.Addr())
	conn, err := ln.Accept()
	if err != nil {
		fail("accept: %v", err)
	}
	sc, err := spdystream.NewConnection(conn, true)
	if err != nil {
		fail("new connection: %v", err)
	}

	var mu sync.Mutex
	pending := map[string]*spdystream.Stream{} // requestID → error stream
	results := make(chan string, 16)

	handler := func(s *spdystream.Stream) {
		h := s.Headers()
		switch h.Get("streamtype") {
		case "echo":
			if h.Get("x-multi") != "a" || len(h.Values("x-multi")) != 2 {
				fmt.Printf("FAIL multi-value header: %v\n", h.Values("x-multi"))
			}
			mirror(s)
		case "stdout":
			s.SendReply(hdr("x-go", "stdout"), false)
			go func() {
				s.Write(pattern(1 << 20))
				s.Close()
			}()
		case "reset-me":
			s.Refuse()
		case "error":
			s.SendReply(http.Header{}, false)
			mu.Lock()
			pending[h.Get("requestid")] = s
			mu.Unlock()
		case "data":
			s.SendReply(http.Header{}, false)
			port, id := h.Get("port"), h.Get("requestid")
			go func() {
				in, _ := io.ReadAll(s)
				s.Write([]byte(fmt.Sprintf("go:%s:%s:", port, id)))
				s.Write(in)
				s.Close()
				mu.Lock()
				es := pending[id]
				delete(pending, id)
				mu.Unlock()
				if es == nil {
					fmt.Printf("FAIL data stream %s without error stream\n", id)
					return
				}
				es.Write([]byte("no-error"))
				es.Close()
			}()
		case "push":
			// rk-stream client asked us to open a stream towards it.
			s.SendReply(http.Header{}, false)
			go func() {
				ps, err := sc.CreateStream(hdr("streamtype", "from-go"), nil, false)
				if err == nil {
					err = ps.WaitTimeout(10 * time.Second)
				}
				if err != nil {
					results <- "FAIL push create: " + err.Error()
					s.Close()
					return
				}
				ps.Write(pattern(300_000))
				ps.Close()
				got, err := io.ReadAll(ps)
				if err != nil || !bytes.Equal(got, pattern(300_000)) {
					results <- fmt.Sprintf("FAIL push echo: err=%v len=%d", err, len(got))
				} else {
					results <- "OK server-push-echo-300KB"
				}
				s.Close()
			}()
		case "ping-me":
			s.SendReply(http.Header{}, false)
			go func() {
				if _, err := sc.Ping(); err != nil {
					results <- "FAIL server ping: " + err.Error()
				} else {
					results <- "OK server-ping"
				}
				s.Close()
			}()
		default:
			s.Refuse()
		}
	}
	done := make(chan struct{})
	go func() {
		sc.Serve(handler)
		close(done)
	}()
	go func() {
		for r := range results {
			fmt.Println(r)
		}
	}()
	select {
	case <-done:
	case <-time.After(120 * time.Second):
		fail("server: client never closed the connection")
	}
	time.Sleep(100 * time.Millisecond)
	fmt.Println("GO-SERVER DONE")
}
