package updater

import "sync"

var (
	uiInstallMu   sync.Mutex
	uiInstalledAt string
	uiInstalled   bool
	// Background downloads, for tests to wait on.
	uiDownloads sync.WaitGroup
)

// InstallUiUpdater replaces the UI updater only when the external-ui settings
// change, and starts its download in the background: a config apply must not
// wait on the network, and a reload with the same settings must not fetch the
// UI again unless the last download failed.
func InstallUiUpdater(externalUI, externalUIURL, externalUIName string) {
	next := NewUiUpdater(externalUI, externalUIURL, externalUIName)
	key := next.externalUIPath + "\x00" + next.externalUIURL
	if next.autoDownloadUI {
		key += "\x00auto"
	}
	uiInstallMu.Lock()
	defer uiInstallMu.Unlock()
	if uiInstalled && key == uiInstalledAt {
		return
	}
	uiInstalledAt, uiInstalled = key, true
	DefaultUiUpdater = next
	uiDownloads.Add(1)
	go func() {
		defer uiDownloads.Done()
		if next.autoDownload() == nil {
			return
		}
		uiInstallMu.Lock()
		if DefaultUiUpdater == next {
			uiInstalled = false
		}
		uiInstallMu.Unlock()
	}()
}

// CurrentUiUpdater is the updater the last config installed.
func CurrentUiUpdater() *UIUpdater {
	uiInstallMu.Lock()
	defer uiInstallMu.Unlock()
	return DefaultUiUpdater
}
