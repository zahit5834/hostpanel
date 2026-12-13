package databases

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProcAddr(t *testing.T) {
	for in, want := range map[string]string{
		"127.0.0.1:1433":          "0100007F:0599",
		"10.1.2.3:80":             "0302010A:0050",
		"[::1]:5432":              "00000000000000000000000001000000:1538",
		"[::ffff:127.0.0.1]:1433": "0100007F:0599",
	} {
		if got := procAddr(netip.MustParseAddrPort(in)); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

// A loopback listener that is not owned by the expected uid gets no bytes:
// the dial fails before the driver could send LOGIN7 (sa password).
func TestPeerDialerRefusesForeignListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan int, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- -1
			return
		}
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 64)
		n, _ := c.Read(buf)
		c.Close()
		got <- n
	}()
	ctx := context.Background()

	foreign := peerDialer{uid: os.Getuid() + 12345, procs: []string{"/proc/net/tcp", "/proc/net/tcp6"}}
	if _, err := foreign.DialContext(ctx, "tcp", ln.Addr().String()); err == nil || !strings.Contains(err.Error(), "kimlik bilgisi gönderilmedi") {
		t.Fatalf("foreign listener accepted: %v", err)
	}
	if n := <-got; n > 0 {
		t.Fatalf("bytes were sent to the foreign listener: %d", n)
	}

	go func() {
		if c, err := ln.Accept(); err == nil {
			c.Close()
		}
	}()
	own := peerDialer{uid: os.Getuid(), procs: []string{"/proc/net/tcp", "/proc/net/tcp6"}}
	c, err := own.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("own listener refused: %v", err)
	}
	c.Close()
}

func TestSocketUIDParsesProcFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tcp")
	os.WriteFile(p, []byte(`  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0599 00000000:0000 0A 00000000:00000000 00:00000000 00000000 10001        0 1 1 0000000000000000 100 0 0 10 0
   1: 0100007F:0599 0100007F:C350 01 00000000:00000000 00:00000000 00000000 10001        0 2 1 0000000000000000 20 4 30 10 -1
   2: 0100007F:C350 0100007F:0599 01 00000000:00000000 00:00000000 00000000   998        0 3 1 0000000000000000 20 4 30 10 -1
`), 0o644)
	uid, err := socketUID([]string{p}, netip.MustParseAddrPort("127.0.0.1:1433"), netip.MustParseAddrPort("127.0.0.1:50000"))
	if err != nil || uid != ServerUID {
		t.Fatalf("uid %d %v", uid, err)
	}
	if _, err := socketUID([]string{p}, netip.MustParseAddrPort("127.0.0.1:1433"), netip.MustParseAddrPort("127.0.0.1:50001")); err == nil {
		t.Fatal("missing socket found")
	}
	// Not accepted yet (inode 0, uid 0): the listener's owner decides.
	os.WriteFile(p, []byte(`  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0599 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 7 1 0000000000000000 100 0 0 10 0
   1: 0100007F:0599 0100007F:C350 01 00000000:00000000 00:00000000 00000000     0        0 0 1 0000000000000000 20 4 30 10 -1
`), 0o644)
	if uid, err := socketUID([]string{p}, netip.MustParseAddrPort("127.0.0.1:1433"), netip.MustParseAddrPort("127.0.0.1:50000")); err != nil || uid != 1001 {
		t.Fatalf("pending accept: uid %d %v", uid, err)
	}
}
