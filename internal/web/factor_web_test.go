package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/zahit5834/hostpanel/internal/auth"
)

// A stolen session whose elevation has lapsed must not be able to enrol,
// re-enrol or regenerate its own second factor (and so mint a /reauth factor),
// nor guess the password through the settings forms.
func TestFactorLifecycleNeedsRecentAuth(t *testing.T) {
	ts, s := newTestServer(t)
	c := client()
	w := webClient{t: t, ts: ts, c: c, csrf: login(t, ts, c)}
	ctx := t.Context()

	// Enrol 2FA while elevated (fresh login).
	_, body := w.get("/settings/security", false)
	_ = body
	req := func(path string, v url.Values) *http.Response {
		if v == nil {
			v = url.Values{}
		}
		v.Set("_csrf", w.csrf)
		r, _ := http.NewRequest("POST", ts.URL+path, strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Referer", ts.URL+"/settings/security")
		res, err := c.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	res := req("/settings/2fa/start", nil)
	b := readBody(res)
	secret := regexp.MustCompile(`Elle giriş: <code>([A-Z2-7]+)</code>`).FindStringSubmatch(b)
	sealed := regexp.MustCompile(`name="sealed" value="([^"]+)"`).FindStringSubmatch(b)
	if secret == nil || sealed == nil {
		t.Fatalf("setup fields missing (%d)", res.StatusCode)
	}
	code := func(at time.Time) string {
		c, _ := totp.GenerateCodeCustom(secret[1], at, totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
		return c
	}
	sealedVal := strings.ReplaceAll(sealed[1], "&#43;", "+")
	if b = readBody(req("/settings/2fa/enable", url.Values{"sealed": {sealedVal}, "code": {code(time.Now().Add(-30 * time.Second))}})); !strings.Contains(b, "İki adımlı doğrulama etkin") {
		t.Fatal("enable failed")
	}
	secretOf := func() string {
		var v string
		s.DB.QueryRowContext(ctx, `SELECT totp_secret FROM users WHERE id=?`, auth.AdminID).Scan(&v)
		return v
	}
	codesOf := func() string {
		var v string
		s.DB.QueryRowContext(ctx, `SELECT group_concat(code_hash) FROM recovery_codes`).Scan(&v)
		return v
	}
	before, beforeCodes := secretOf(), codesOf()

	// Elevation lapses: every factor/password route goes to /reauth and changes nothing.
	s.DB.Exec(`UPDATE sessions SET elevated_until=0`)
	for _, p := range []struct {
		path string
		v    url.Values
	}{
		{"/settings/2fa/start", nil},
		{"/settings/2fa/enable", url.Values{"sealed": {sealedVal}, "code": {code(time.Now())}}},
		{"/settings/recovery", nil},
		{"/settings/2fa/disable", url.Values{"password": {"correct-horse-1"}, "code": {code(time.Now())}}},
		{"/settings/password", url.Values{"current": {"guess"}, "new": {"another-password-1"}, "confirm": {"another-password-1"}}},
	} {
		res := req(p.path, p.v)
		res.Body.Close()
		if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "/reauth?next=") {
			t.Fatalf("%s without elevation: %d %s", p.path, res.StatusCode, res.Header.Get("Location"))
		}
	}
	if secretOf() != before || codesOf() != beforeCodes {
		t.Fatal("factor changed without elevation")
	}
	var n int
	s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM login_attempts WHERE success=0`).Scan(&n)
	if n != 0 {
		t.Fatalf("unexpected failures recorded: %d", n)
	}

	// Elevated again: a wrong current password counts as a failed login (rate limit + fail2ban).
	s.DB.Exec(`UPDATE sessions SET elevated_until=?`, 1<<40)
	for i := 0; i < auth.MaxFailures; i++ {
		res := req("/settings/password", url.Values{"current": {"guess"}, "new": {"another-password-1"}, "confirm": {"another-password-1"}})
		res.Body.Close()
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("wrong password %d: %d", i, res.StatusCode)
		}
	}
	res = req("/settings/password", url.Values{"current": {"correct-horse-1"}, "new": {"another-password-1"}, "confirm": {"another-password-1"}})
	res.Body.Close()
	if res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("password guessing not limited: %d", res.StatusCode)
	}
}

// Second-factor failures are capped per account, whatever the source address.
func TestFactorAccountLimit(t *testing.T) {
	ts, s := newTestServer(t)
	c := client()
	w := webClient{t: t, ts: ts, c: c, csrf: login(t, ts, c)}
	ctx := t.Context()
	setup, err := s.Auth.NewTOTP("admin")
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totp.GenerateCodeCustom(setup.Secret, time.Now(), totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if _, err := s.Auth.EnableTOTP(ctx, setup.Sealed, code); err != nil {
		t.Fatal(err)
	}

	// One wrong code on /reauth is recorded for the account as well as the IP.
	s.DB.Exec(`UPDATE sessions SET elevated_until=0`)
	if res := w.post("/reauth", url.Values{"code": {"000000"}, "next": {"/"}}); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong code %d", res.StatusCode)
	}
	var n int
	s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM login_attempts WHERE ip=? AND success=0`, auth.AccountFactorKey).Scan(&n)
	if n != 1 {
		t.Fatalf("account failures %d", n)
	}
	// Failures from other addresses (simulated) fill the account budget: even a
	// correct code from a clean address is refused until the window passes.
	now := time.Now().Unix()
	for i := 1; i < auth.MaxFactorFailures; i++ {
		s.DB.Exec(`INSERT INTO login_attempts(ts, ip, success) VALUES(?,?,0)`, now, auth.AccountFactorKey)
	}
	s.DB.Exec(`DELETE FROM login_attempts WHERE ip<>?`, auth.AccountFactorKey) // the IP itself is clean
	good, _ := totp.GenerateCodeCustom(setup.Secret, time.Now().Add(30*time.Second), totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if res := w.post("/reauth", url.Values{"code": {good}, "next": {"/"}}); res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("account limit not applied: %d", res.StatusCode)
	}
	if se, _ := s.Auth.Admin(ctx); !se.TOTPEnabled {
		t.Fatal("2fa lost")
	}
	// The login history does not show the account key.
	atts, _ := s.Auth.RecentAttempts(ctx, 50)
	for _, a := range atts {
		if a.IP == auth.AccountFactorKey {
			t.Fatal("account key listed as an IP")
		}
	}
}

func readBody(res *http.Response) string {
	defer res.Body.Close()
	var sb strings.Builder
	buf := make([]byte, 32<<10)
	for {
		n, err := res.Body.Read(buf)
		sb.Write(buf[:n])
		if err != nil {
			return sb.String()
		}
	}
}
