package updater

import (
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

var uiTestHome sync.Once

func TestInstallUiUpdaterDownloadsInBackgroundOncePerSettings(t *testing.T) {
	// The downloads outlive the test, so the home they write under is set
	// once and stays.
	uiTestHome.Do(func() {
		home, err := os.MkdirTemp("", "ui-updater-")
		if err != nil {
			t.Fatal(err)
		}
		C.SetHomeDir(home)
	})
	t.Cleanup(func() {
		uiInstallMu.Lock()
		uiInstalledAt, uiInstalled = "", false
		uiInstallMu.Unlock()
	})
	var hits atomic.Int32
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		<-release
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(release) })

	wait := func(want int32) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for hits.Load() < want && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if got := hits.Load(); got != want {
			t.Fatalf("downloads = %d, want %d", got, want)
		}
	}

	start := time.Now()
	InstallUiUpdater("ui", server.URL+"/a.zip", "")
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("install waited %v on the download", elapsed)
	}
	wait(1)

	InstallUiUpdater("ui", server.URL+"/a.zip", "")
	time.Sleep(50 * time.Millisecond)
	wait(1)

	InstallUiUpdater("ui", server.URL+"/b.zip", "")
	wait(2)
}
