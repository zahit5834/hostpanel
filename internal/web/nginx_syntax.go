package web

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/zahit5834/hostpanel/internal/exec"
	"github.com/zahit5834/hostpanel/internal/logs"
	"github.com/zahit5834/hostpanel/internal/sites"
	"github.com/zahit5834/hostpanel/internal/store"
)

// setNginxSyntax records how HTTP/2 is written in the installed configs:
// "listen" ("listen 443 ssl http2", nginx < 1.25.1) or "h2" ("http2 on;").
const setNginxSyntax = "nginx_syntax"

// NginxSyntaxSync re-renders every nginx config once when the host's nginx
// changed HTTP/2 syntax — after a release upgrade (Ubuntu 24.04 → 26.04, nginx
// 1.24 → 1.28) the old form still works but warns on every nginx -t. Root
// rewrites the panel, mail and catch-all vhosts (hp-update.sh refresh-vhost);
// sites get one "re-apply nginx" job each. Runs once at start.
func (s *Server) NginxSyntaxSync(ctx context.Context) {
	if s.Cfg.DryRun || s.Sites == nil {
		return
	}
	cur := "listen"
	if sites.DetectNginxH2(ctx, s.Sites.Probe) {
		cur = "h2"
	}
	// Configs written before this setting existed use the listen form.
	if store.GetSetting(ctx, s.DB, setNginxSyntax, "listen") == cur {
		store.SetSetting(ctx, s.DB, setNginxSyntax, cur)
		return
	}
	c := exec.Helper(s.Cfg.ScriptsDir, "hp-update.sh", "refresh-vhost")
	c.Timeout = 2 * time.Minute
	if _, err := s.Runner.Run(ctx, c); err != nil {
		s.Log.Warn("nginx syntax change: panel vhost refresh failed; retrying at next start", "err", err)
		return
	}
	all, err := s.Sites.Store.List(ctx, 0)
	if err != nil {
		return
	}
	n := 0
	for _, st := range all {
		if st.Status == sites.StatusProvisioning {
			continue
		}
		if _, err := s.Sites.SubmitOp(ctx, st, sites.OpReapplyNginx); err == nil {
			n++
		}
	}
	store.SetSetting(ctx, s.DB, setNginxSyntax, cur)
	s.Log.Info("nginx HTTP/2 syntax changed; configs re-rendered", "syntax", cur, "sites", n)
	s.Activity.Record(ctx, logs.Entry{Action: "nginx.syntax",
		Summary: fmt.Sprintf("nginx sürümü değişti: yapılandırmalar yeni HTTP/2 yazımıyla yeniden üretiliyor (panel, posta, %d site)", n)}, nil)
}

// setSiteUnitRev records which site unit revision is installed, with whether
// systemd enforced port rules at the time ("1/bpf", "1/nobpf"): a release
// upgrade to a systemd with BPF (Ubuntu 26.04) re-renders the units too.
const setSiteUnitRev = "site_unit_rev"

// SiteUnitSync re-renders every site's systemd unit once per revision. The
// sites keep running: systemd applies the new port rules on daemon-reload.
func (s *Server) SiteUnitSync(ctx context.Context) {
	if s.Cfg.DryRun || s.Sites == nil {
		return
	}
	rev := sites.UnitRev + "/nobpf"
	if res, err := s.Sites.Probe.Run(ctx, exec.Cmd{Name: "systemctl", Args: []string{"--version"}}); err == nil &&
		strings.Contains(res.Stdout, "+BPF_FRAMEWORK") {
		rev = sites.UnitRev + "/bpf"
	}
	if store.GetSetting(ctx, s.DB, setSiteUnitRev, "") == rev {
		return
	}
	n, err := s.Sites.RefreshUnits(ctx)
	if err != nil {
		s.Log.Warn("site unit refresh incomplete; retrying at next start", "err", err, "refreshed", n)
		return
	}
	store.SetSetting(ctx, s.DB, setSiteUnitRev, rev)
	s.Log.Info("site units refreshed", "rev", rev, "sites", n)
	if strings.HasSuffix(rev, "/bpf") && n > 0 {
		s.Activity.Record(ctx, logs.Entry{Action: "site.units",
			Summary: fmt.Sprintf("%d sitenin systemd servisi port kısıtlamasıyla yenilendi (her site yalnızca kendi portunu dinleyebilir; yeniden başlatma yok)", n)}, nil)
	}
}
