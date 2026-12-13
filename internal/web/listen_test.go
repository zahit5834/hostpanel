package web

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestListenersSocketAndMarker(t *testing.T) {
	_, s := newTestServer(t)
	dir := t.TempDir()
	s.Cfg.Socket = filepath.Join(dir, "panel.sock")
	s.Cfg.Listen = "127.0.0.1:0"
	marker := filepath.Join(dir, "marker")

	// No marker yet (first start after an update): socket and TCP.
	u, tcp, err := s.Listeners(marker)
	if err != nil || u == nil || tcp == nil {
		t.Fatalf("transition listeners: %v %v %v", u, tcp, err)
	}
	if fi, err := os.Stat(s.Cfg.Socket); err != nil || fi.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode %v %v", fi, err)
	}
	u.Close()
	tcp.Close()

	// Marker present: unix only. A stale socket file is replaced.
	if err := os.WriteFile(marker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	stale, _ := net.Listen("unix", s.Cfg.Socket)
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	stale.Close()
	u, tcp, err = s.Listeners(marker)
	if err != nil || u == nil || tcp != nil {
		t.Fatalf("socket-only listeners: %v %v %v", u, tcp, err)
	}

	// Requests over the socket are nginx's: X-Real-IP is trusted (trust_proxy).
	s.Cfg.TrustProxy = true
	hs := s.HTTPServer()
	go hs.Serve(u)
	defer hs.Close()
	c := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", s.Cfg.Socket)
	}}}
	req, _ := http.NewRequest("POST", "http://localhost/login", strings.NewReader("username=admin&password=wrong"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://localhost")
	req.Header.Set("X-Real-IP", "203.0.113.7")
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	atts, _ := s.Auth.RecentAttempts(t.Context(), 5)
	if len(atts) == 0 || atts[0].IP != "203.0.113.7" {
		t.Fatalf("client ip over unix: %+v (status %d)", atts, res.StatusCode)
	}

	// Without a socket configured (dev) only TCP is opened.
	s.Cfg.Socket = ""
	u, tcp, err = s.Listeners(marker)
	if err != nil || u != nil || tcp == nil {
		t.Fatalf("dev listeners: %v %v %v", u, tcp, err)
	}
	tcp.Close()
}
