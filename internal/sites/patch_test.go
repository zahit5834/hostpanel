package sites

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/zahit5834/hostpanel/internal/runtimes"
)

func TestChannelAndNewer(t *testing.T) {
	if Channel("dotnet-releases", "10.0.14") != "10.0" || Channel("node-dist", "24.11.1") != "24" || Channel("", "1.2.3") != "" {
		t.Fatal("channel")
	}
	if !newer("10.0.15", "10.0.9") || newer("10.0.9", "10.0.15") || newer("1.2.3", "1.2.3") {
		t.Fatal("newer")
	}
}

func TestPHPDistroOffers(t *testing.T) {
	def := &runtimes.Definition{ID: "php", DisplayName: "PHP"}
	all := []Site{{ID: 1, RuntimeID: "php", RuntimeVersion: "8.3"}, {ID: 2, RuntimeID: "php", RuntimeVersion: "8.5"},
		{ID: 3, RuntimeID: "php", RuntimeVersion: "8.3"}, {ID: 4, RuntimeID: "node", RuntimeVersion: "8.3"}}
	got := distroOffers(def, all, []string{"8.3"}, []runtimes.Available{{Version: "8.5"}})
	if len(got) != 1 || got[0].From != "8.3" || got[0].To != "8.5" || !got[0].Distro || got[0].ToInstalled ||
		len(got[0].Sites) != 2 || got[0].Sites[0] != 1 || got[0].Sites[1] != 3 {
		t.Fatalf("%+v", got)
	}
	if got := distroOffers(def, all[1:2], []string{"8.5"}, []runtimes.Available{{Version: "8.5"}}); len(got) != 0 {
		t.Fatalf("no site on an old PHP: %+v", got)
	}

	old := runtimes.OSRelease
	defer func() { runtimes.OSRelease = old }()
	runtimes.OSRelease = filepath.Join(t.TempDir(), "os-release")
	os.WriteFile(runtimes.OSRelease, []byte("ID=ubuntu\nVERSION_ID=\"26.04\"\n"), 0o644)
	for _, c := range []struct {
		src, from, to string
		ok            bool
	}{
		{"php-ubuntu", "8.3", "8.5", true},
		{"php-ubuntu", "8.5", "8.5", false},
		{"php-ubuntu", "8.3", "8.4", false}, // not the release's PHP
		{"php-ubuntu", "8.3;x", "8.5", false},
		{"node-dist", "24.1.0", "24.2.0", true},
		{"node-dist", "22.1.0", "24.2.0", false},
		{"dotnet-releases", "8.3", "8.5", false},
	} {
		if validPatch(c.src, c.from, c.to) != c.ok {
			t.Errorf("%+v", c)
		}
	}
}
