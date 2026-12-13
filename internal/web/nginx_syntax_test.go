package web

import (
	"context"
	"strings"
	"testing"

	"github.com/zahit5834/hostpanel/internal/exec"
	"github.com/zahit5834/hostpanel/internal/store"
)

type nginxProbe struct{ version, systemd string }

func (p nginxProbe) Run(ctx context.Context, c exec.Cmd) (exec.Result, error) {
	switch c.Name {
	case "nginx":
		return exec.Result{Stderr: "nginx version: nginx/" + p.version + " (Ubuntu)\n"}, nil
	case "systemctl":
		return exec.Result{Stdout: p.systemd}, nil
	}
	return exec.Result{}, nil
}

type recRunner struct{ calls []string }

func (r *recRunner) Run(ctx context.Context, c exec.Cmd) (exec.Result, error) {
	r.calls = append(r.calls, c.Name+" "+strings.Join(c.Args, " "))
	return exec.Result{}, nil
}

// After a release upgrade (nginx 1.24 → 1.28) the panel re-renders every
// config once; on a 24.04 host (or the second start) nothing happens.
func TestNginxSyntaxSync(t *testing.T) {
	_, s := newTestServer(t)
	ctx := context.Background()
	s.Cfg.DryRun = false
	rec := &recRunner{}
	s.Runner = rec
	oldProbe := s.Sites.Probe
	defer func() { s.Sites.Probe = oldProbe }()

	s.Sites.Probe = nginxProbe{version: "1.24.0"}
	s.NginxSyntaxSync(ctx)
	if len(rec.calls) != 0 || store.GetSetting(ctx, s.DB, setNginxSyntax, "") != "listen" {
		t.Fatalf("1.24: %v", rec.calls)
	}

	s.Sites.Probe = nginxProbe{version: "1.28.3"}
	s.NginxSyntaxSync(ctx)
	if len(rec.calls) != 1 || !strings.HasSuffix(rec.calls[0], "hp-update.sh refresh-vhost") ||
		store.GetSetting(ctx, s.DB, setNginxSyntax, "") != "h2" {
		t.Fatalf("1.28: %v", rec.calls)
	}
	s.NginxSyntaxSync(ctx)
	if len(rec.calls) != 1 {
		t.Fatalf("second start re-rendered again: %v", rec.calls)
	}
}

// The site unit revision is recorded with the systemd capability: moving to
// a systemd with BPF (Ubuntu 26.04) re-renders the units once more.
func TestSiteUnitSync(t *testing.T) {
	_, s := newTestServer(t)
	ctx := context.Background()
	s.Cfg.DryRun = false
	oldProbe := s.Sites.Probe
	defer func() { s.Sites.Probe = oldProbe }()
	s.Sites.Probe = nginxProbe{systemd: "systemd 255 (255.4-1ubuntu8)\n+PAM -BPF_FRAMEWORK\n"}
	s.SiteUnitSync(ctx)
	if got := store.GetSetting(ctx, s.DB, setSiteUnitRev, ""); got != "1/nobpf" {
		t.Fatalf("24.04: %q", got)
	}
	s.Sites.Probe = nginxProbe{systemd: "systemd 259 (259.9-0ubuntu0.1)\n+PAM +BPF_FRAMEWORK +BTF\n"}
	s.SiteUnitSync(ctx)
	if got := store.GetSetting(ctx, s.DB, setSiteUnitRev, ""); got != "1/bpf" {
		t.Fatalf("26.04: %q", got)
	}
}
