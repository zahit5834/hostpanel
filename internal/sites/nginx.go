package sites

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"text/template"

	"github.com/zahit5834/hostpanel/internal/exec"
	"github.com/zahit5834/hostpanel/internal/runtimes"
)

// nginx modes derived from site status.
const (
	ModeApp         = "app"
	ModePlaceholder = "placeholder"
	ModeStopped     = "stopped"
	ModeMaintenance = "maintenance"
	ModeDisabled    = "disabled"
)

// ModeFor maps a site status to how nginx should serve it.
func ModeFor(status string) string {
	switch status {
	case StatusRunning, StatusError:
		return ModeApp
	case StatusStopped:
		return ModeStopped
	case StatusMaintenance:
		return ModeMaintenance
	case StatusDisabled:
		return ModeDisabled
	default:
		return ModePlaceholder
	}
}

// NginxData is passed to the nginx templates.
type NginxData struct {
	Domain          string
	ServerNames     []string // names served by the main server block
	RedirectFrom    []string // names that 301 to RedirectTo
	RedirectTo      string
	Mode            string
	Type            string
	Port            int
	Root            string
	Index           string
	SPA             bool
	DocRoot         string   // PHP: Root + optional docroot field
	PHPSocket       string   // PHP: php-fpm socket
	FrontController bool     // PHP: unknown paths go to index.php
	NoExecDirs      []string // PHP: persistent dirs where .php is denied
	MaxUploadMB     int
	Gzip            bool
	Snippet         string
	AccessLog       string
	ErrorLog        string
	PagesDir        string
	ErrorPage       string // page served for 503 in non-app modes
	ACMERoot        string

	TLS         *TLSPaths // nil: HTTP only
	H2Directive bool      // nginx >= 1.25.1: "http2 on;" instead of "listen … http2"
	ForceHTTPS  bool      // effective only with TLS
	HSTS        bool      // effective only with TLS
	ProbeToken  string    // answered at /.well-known/hostpanel-probe (SSL pre-check)
}

// TLSPaths is the active certificate as nginx sees it.
type TLSPaths struct {
	Cert, Key string
	Names     []string // names the certificate covers (may contain *.wildcards)
}

// Covered reports whether the certificate covers name (templates use it to
// decide whether a redirect-only server block can also listen on 443).
func (d NginxData) Covered(name string) bool {
	if d.TLS == nil {
		return false
	}
	for _, n := range d.TLS.Names {
		if n == name {
			return true
		}
		if strings.HasPrefix(n, "*.") {
			if i := strings.IndexByte(name, '.'); i > 0 && name[i:] == n[1:] {
				return true
			}
		}
	}
	return false
}

// RedirectScheme is the scheme used by www/apex redirect blocks.
func (d NginxData) RedirectScheme() string {
	if d.TLS != nil && d.ForceHTTPS {
		return "https"
	}
	return "$scheme"
}

// nginxH2 caches whether this host's nginx has the "http2 on;" directive
// (1.25.1+; Ubuntu 26.04 ships 1.28, 24.04 ships 1.24). There "listen … ssl
// http2" still works but warns on every nginx -t. lib.sh nginx_h2_directive
// decides the same for the configs root writes.
var nginxH2 struct {
	once sync.Once
	on   bool
}

// NginxH2Directive reports (once per process) whether this host's nginx
// takes "http2 on;".
func NginxH2Directive(ctx context.Context, probe exec.Runner) bool {
	return nginxH2Directive(ctx, probe)
}

func nginxH2Directive(ctx context.Context, probe exec.Runner) bool {
	nginxH2.once.Do(func() { nginxH2.on = DetectNginxH2(ctx, probe) })
	return nginxH2.on
}

// DetectNginxH2 runs "nginx -v" (unprivileged) and parses the version.
func DetectNginxH2(ctx context.Context, probe exec.Runner) bool {
	if probe == nil {
		return false
	}
	res, err := probe.Run(ctx, exec.Cmd{Name: "nginx", Args: []string{"-v"}})
	if err != nil {
		return false
	}
	return NginxHasH2Directive(res.Stderr + res.Stdout)
}

var nginxVerRe = regexp.MustCompile(`nginx/(\d+)\.(\d+)\.(\d+)`)

// NginxHasH2Directive parses "nginx version: nginx/1.28.3 (Ubuntu)".
func NginxHasH2Directive(v string) bool {
	m := nginxVerRe.FindStringSubmatch(v)
	if m == nil {
		return false
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	c, _ := strconv.Atoi(m[3])
	return a > 1 || (a == 1 && (b > 25 || (b == 25 && c >= 1)))
}

// NginxDataFor builds template data for s in the given mode.
func NginxDataFor(s Site, def *runtimes.Definition, mode, templatesDir string) NginxData {
	d := NginxData{
		Domain:      s.Domain,
		Mode:        mode,
		Type:        def.Type,
		Port:        s.Port,
		Root:        s.Dir() + "/current",
		Index:       "index.html",
		MaxUploadMB: s.MaxUploadMB,
		Gzip:        s.Gzip,
		HSTS:        s.HSTS,
		ForceHTTPS:  s.ForceHTTPS,
		Snippet:     strings.TrimSpace(s.CustomSnippet),
		AccessLog:   "/var/log/nginx/hp-" + s.Domain + ".access.log",
		ErrorLog:    "/var/log/nginx/hp-" + s.Domain + ".error.log",
		PagesDir:    filepath.Join(templatesDir, "pages") + "/",
		ErrorPage:   "503.html",
		ACMERoot:    "/var/www/letsencrypt",
	}
	if mode == ModeDisabled {
		d.ErrorPage = "disabled.html"
	}
	if v := s.Fields["index"]; v != "" {
		d.Index = v
	}
	d.SPA = s.Fields["spa"] == "evet"
	if def.Type == runtimes.TypeFastCGI {
		d.Index = "index.php"
		if v := s.Fields["index"]; v != "" {
			d.Index = v
		}
		d.DocRoot = d.Root
		if v := s.Fields["docroot"]; v != "" {
			d.DocRoot = d.Root + "/" + v
		}
		d.PHPSocket = PHPSocket(s.Domain)
		d.FrontController = s.Fields["frontController"] != "hayır"
		for _, p := range s.PersistentDirs {
			// Only dirs below the web root are reachable by URL.
			rel := p
			if v := s.Fields["docroot"]; v != "" {
				var ok bool
				if rel, ok = strings.CutPrefix(p, v+"/"); !ok {
					continue
				}
			}
			d.NoExecDirs = append(d.NoExecDirs, rel)
		}
	}
	switch s.WWWMode {
	case WWWToWWW:
		d.ServerNames = append([]string{s.WWWName()}, s.Aliases...)
		d.RedirectFrom, d.RedirectTo = []string{s.Domain}, s.WWWName()
	case WWWToApex:
		d.ServerNames = append([]string{s.Domain}, s.Aliases...)
		d.RedirectFrom, d.RedirectTo = []string{s.WWWName()}, s.Domain
	default:
		d.ServerNames = append([]string{s.Domain, s.WWWName()}, s.Aliases...)
	}
	if s.Wildcard {
		// Exact names (other sites, the mail host, the panel) still win: nginx
		// checks exact server_names before wildcard ones.
		d.ServerNames = append(d.ServerNames, s.WildcardName())
	}
	return d
}

// RenderNginx renders the runtime's nginx template from templatesDir/nginx/.
// common.conf.tpl (shared blocks) is always loaded alongside it.
func RenderNginx(templatesDir, name string, d NginxData) (string, error) {
	dir := filepath.Join(templatesDir, "nginx")
	t, err := template.New(name).Funcs(template.FuncMap{"join": strings.Join}).
		ParseFiles(filepath.Join(dir, "common.conf.tpl"), filepath.Join(dir, name))
	if err != nil {
		return "", fmt.Errorf("nginx şablonu: %w", err)
	}
	var b bytes.Buffer
	if err := t.ExecuteTemplate(&b, name, d); err != nil {
		return "", fmt.Errorf("nginx şablonu: %w", err)
	}
	out := b.String()
	if err := ValidateConf(out, d.Domain); err != nil {
		return "", err
	}
	return out, nil
}
