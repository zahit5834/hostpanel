package sites

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/zahit5834/hostpanel/internal/runtimes"
)

// TestMain pins the distribution to Ubuntu 24.04 (PHP 8.3) so the PHP tests
// do not depend on the host's /etc/os-release.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "hp-osrel")
	if err != nil {
		panic(err)
	}
	runtimes.OSRelease = filepath.Join(dir, "os-release")
	os.WriteFile(runtimes.OSRelease, []byte("ID=ubuntu\nVERSION_ID=\"24.04\"\n"), 0o644)
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}
