package databases

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// ServerUID is the uid SQL Server runs as in its container (the image's mssql
// user, also the owner of the data volume). With --network host its sockets
// are host sockets owned by that uid, and /proc/net/tcp shows it.
const ServerUID = 10001

// peerDialer refuses a loopback connection whose server end is not owned by
// uid. While the container is down (recreate, update, relocate, crash, boot),
// any local user, e.g. a hosted site, can bind 127.0.0.1:1433; without this
// check the panel would hand it the sa password (current and pending) in the
// LOGIN7 packet, since the TLS certificate is not verified (self-signed). The
// check runs after connect and before the driver writes anything: an accepted
// socket inherits the uid of the listening socket, so the entry matching our
// connection names its real owner, race-free.
type peerDialer struct {
	uid   int
	procs []string // /proc/net/tcp, /proc/net/tcp6 (tests substitute files)
}

func newPeerDialer() peerDialer {
	return peerDialer{uid: ServerUID, procs: []string{"/proc/net/tcp", "/proc/net/tcp6"}}
}

func (d peerDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if err := d.check(c); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (d peerDialer) check(c net.Conn) error {
	local, ok1 := c.LocalAddr().(*net.TCPAddr)
	remote, ok2 := c.RemoteAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		return fmt.Errorf("MSSQL: beklenmeyen bağlantı türü")
	}
	rip, _ := netip.AddrFromSlice(remote.IP)
	if !rip.Unmap().IsLoopback() {
		return nil // only loopback can be claimed by a local user
	}
	uid, err := socketUID(d.procs, remote.AddrPort(), local.AddrPort())
	if err != nil {
		return fmt.Errorf("MSSQL: %s ucunun sahibi doğrulanamadı: %w", remote, err)
	}
	if uid != d.uid {
		return fmt.Errorf("MSSQL: %s portunu SQL Server değil uid %d dinliyor; kimlik bilgisi gönderilmedi (container çalışıyor mu?)", remote, uid)
	}
	return nil
}

// socketUID returns the owner of the server side of our connection (local
// end srv, remote end cli). Until the server has accept()ed it, that socket
// has no inode and shows uid 0; we wait up to a second for the accept and
// then use the listening socket instead: Linux lets only one user listen on
// an address (SO_REUSEPORT requires the same uid), so the listener on srv (or
// on the wildcard address of its port) is the one we reached.
func socketUID(procs []string, srv, cli netip.AddrPort) (int, error) {
	conn := procAddr(srv) + " " + procAddr(cli)
	listen := map[string]bool{}
	for _, a := range []netip.Addr{srv.Addr().Unmap(), netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
		zero := netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
		if a.Is6() {
			zero = netip.AddrPortFrom(netip.IPv6Unspecified(), 0)
		}
		listen[procAddr(netip.AddrPortFrom(a, srv.Port()))+" "+procAddr(zero)] = true
	}
	deadline := time.Now().Add(time.Second)
	for {
		uid, inode, found, lst := scanProc(procs, conn, listen)
		switch {
		case found && inode != "0":
			return uid, nil
		case !found:
			return 0, fmt.Errorf("soket bulunamadı")
		case time.Now().After(deadline):
			if lst < 0 {
				return 0, fmt.Errorf("dinleyen soket bulunamadı")
			}
			return lst, nil
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// scanProc finds the connection entry (uid, inode) and the uid of a matching
// LISTEN entry (-1 if none).
func scanProc(procs []string, conn string, listen map[string]bool) (uid int, inode string, found bool, lst int) {
	lst = -1
	for _, p := range procs {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fs := strings.Fields(sc.Text())
			if len(fs) < 10 {
				continue
			}
			key := fs[1] + " " + fs[2]
			u, err := strconv.Atoi(fs[7])
			if err != nil {
				continue
			}
			if key == conn {
				uid, inode, found = u, fs[9], true
			} else if fs[3] == "0A" && listen[key] {
				lst = u
			}
		}
		f.Close()
	}
	return uid, inode, found, lst
}

// procAddr formats an address like /proc/net/tcp{,6}: the IP as 32-bit words
// in host (little-endian) order, hex upper case, then ":" and the port.
func procAddr(ap netip.AddrPort) string {
	a := ap.Addr()
	var b []byte
	if a.Is4() || a.Is4In6() {
		v := a.Unmap().As4()
		b = v[:]
	} else {
		v := a.As16()
		b = v[:]
	}
	out := make([]byte, len(b))
	for i := 0; i < len(b); i += 4 {
		binary.LittleEndian.PutUint32(out[i:], binary.BigEndian.Uint32(b[i:]))
	}
	return strings.ToUpper(hex.EncodeToString(out)) + fmt.Sprintf(":%04X", ap.Port())
}
