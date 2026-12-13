package web

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/zahit5834/hostpanel/internal/exec"
	"github.com/zahit5834/hostpanel/internal/logs"
)

// keyUnix marks requests that arrived over the unix socket (nginx).
const keyUnix ctxKey = 100

// connContext tags unix-socket connections so withClientIP can treat them like
// nginx on loopback.
func connContext(ctx context.Context, c net.Conn) context.Context {
	if c.LocalAddr().Network() == "unix" {
		return context.WithValue(ctx, keyUnix, true)
	}
	return ctx
}

func viaUnix(r *http.Request) bool {
	v, _ := r.Context().Value(keyUnix).(bool)
	return v
}

// Listeners opens the panel's listeners. In production the panel serves on a
// unix socket in its RuntimeDirectory (hostpanel:www-data 2750): a site user,
// who can bind any free loopback port, can neither claim that address while
// the panel is down nor connect to it. The TCP address is kept only until root
// has switched the nginx vhost to the socket (marker file), because a panel
// update is driven by the previous release's hp-update.sh, which health-checks
// over TCP. Either listener may be nil.
func (s *Server) Listeners(marker string) (unixLn, tcpLn net.Listener, err error) {
	if s.Cfg.Socket != "" {
		unixLn, err = listenUnix(s.Cfg.Socket)
		if err != nil {
			return nil, nil, err
		}
		if _, e := os.Stat(marker); e == nil {
			return unixLn, nil, nil
		}
	}
	tcpLn, err = net.Listen("tcp", s.Cfg.Listen)
	if err != nil {
		if unixLn != nil {
			unixLn.Close()
		}
		return nil, nil, err
	}
	return unixLn, tcpLn, nil
}

func listenUnix(path string) (net.Listener, error) {
	// A socket left behind by a crash would make bind fail. Only a socket is
	// removed, never another file type.
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&fs.ModeSocket != 0 {
		os.Remove(path)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("unix socket %s: %w", path, err)
	}
	// Group www-data comes from the setgid RuntimeDirectory; others get nothing.
	if err := os.Chmod(path, 0o660); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// SwitchToSocket asks root to point the nginx vhost at the unix socket (it
// checks /healthz over the socket first and writes the marker), then closes
// the TCP listener. Called once, a few minutes after start, when the panel was
// started with both listeners (the first start after an update from a release
// without the socket): by then the old updater's health check has finished.
func (s *Server) SwitchToSocket(ctx context.Context, tcpLn net.Listener) {
	if tcpLn == nil {
		return
	}
	c := exec.Helper(s.Cfg.ScriptsDir, "hp-update.sh", "panel-socket")
	c.Timeout = 2 * time.Minute
	if _, err := s.Runner.Run(ctx, c); err != nil {
		if !errors.Is(err, context.Canceled) {
			s.Log.Warn("panel socket switch failed; staying on TCP until the next start", "err", err)
		}
		return
	}
	tcpLn.Close()
	s.Log.Info("nginx now proxies to the unix socket; TCP listener closed", "socket", s.Cfg.Socket)
	s.Activity.Record(ctx, logs.Entry{Action: "panel.socket",
		Summary: "Panel artık yalnızca Unix soketinde dinliyor (" + s.Cfg.Socket + "); 127.0.0.1 TCP portu kapatıldı"}, nil)
}
