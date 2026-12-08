package updater

import (
	"archive/zip"
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

// A fresh home and install state; the downloads started are waited out
// before the home goes back.
func uiTestHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	previous := C.Path.HomeDir()
	C.SetHomeDir(home)
	reset := func() {
		uiInstallMu.Lock()
		uiInstalledAt, uiInstalled = "", false
		DefaultUiUpdater = &UIUpdater{}
		uiInstallMu.Unlock()
	}
	reset()
	t.Cleanup(func() {
		uiDownloads.Wait()
		reset()
		C.SetHomeDir(previous)
	})
	return home
}

func uiZip(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	f, err := w.Create("panel/index.html")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte("<html></html>"))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func waitHits(t *testing.T, hits *atomic.Int32, want int32) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for hits.Load() < want && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := hits.Load(); got != want {
		t.Fatalf("downloads = %d, want %d", got, want)
	}
}

func TestInstallUiUpdaterDownloadsInBackgroundOncePerSettings(t *testing.T) {
	uiTestHome(t)
	var hits atomic.Int32
	release := make(chan struct{})
	body := uiZip(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		<-release
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)
	released := false
	t.Cleanup(func() {
		if !released {
			close(release)
		}
	})

	start := time.Now()
	InstallUiUpdater("ui", server.URL+"/a.zip", "")
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("install waited %v on the download", elapsed)
	}
	waitHits(t, &hits, 1)

	InstallUiUpdater("ui", server.URL+"/a.zip", "")
	time.Sleep(50 * time.Millisecond)
	waitHits(t, &hits, 1)

	// The new settings' download waits for the one under way.
	InstallUiUpdater("ui", server.URL+"/b.zip", "")
	time.Sleep(50 * time.Millisecond)
	waitHits(t, &hits, 1)
	released = true
	close(release)
	uiDownloads.Wait()
	if CurrentUiUpdater().externalUIURL != server.URL+"/b.zip" {
		t.Fatalf("current updater fetches %s", CurrentUiUpdater().externalUIURL)
	}
}

// A failed download is tried again by the next apply with the same settings.
func TestInstallUiUpdaterRetriesAFailedDownload(t *testing.T) {
	home := uiTestHome(t)
	var hits atomic.Int32
	body := uiZip(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("down"))
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)

	InstallUiUpdater("ui", server.URL+"/a.zip", "")
	uiDownloads.Wait()
	InstallUiUpdater("ui", server.URL+"/a.zip", "")
	uiDownloads.Wait()
	waitHits(t, &hits, 2)
	if _, err := os.Stat(filepath.Join(home, "ui", "index.html")); err != nil {
		t.Fatalf("UI not installed after the retry: %v", err)
	}
	InstallUiUpdater("ui", server.URL+"/a.zip", "")
	uiDownloads.Wait()
	waitHits(t, &hits, 2)
}

// Downloads from an old and a new updater, and one asked for through the
// API, never extract into the shared temporary directory at once.
func TestUiDownloadsDoNotOverlap(t *testing.T) {
	home := uiTestHome(t)
	var inFlight, most, hits atomic.Int32
	body := uiZip(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		n := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			m := most.Load()
			if n <= m || most.CompareAndSwap(m, n) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)

	InstallUiUpdater("ui", server.URL+"/a.zip", "")
	old := CurrentUiUpdater()
	InstallUiUpdater("ui", server.URL+"/b.zip", "")
	done := make(chan error, 2)
	go func() { done <- old.DownloadUI() }()
	go func() { done <- CurrentUiUpdater().DownloadUI() }()
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	uiDownloads.Wait()
	if most.Load() != 1 {
		t.Fatalf("%d downloads ran at once", most.Load())
	}
	if hits.Load() < 2 {
		t.Fatalf("downloads = %d, want at least 2", hits.Load())
	}
	if _, err := os.Stat(filepath.Join(home, "ui", "index.html")); err != nil {
		t.Fatalf("UI not installed: %v", err)
	}
}
