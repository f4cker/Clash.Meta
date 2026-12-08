package updater

import "sync"

var (
	uiInstallMu   sync.Mutex
	uiInstalledAt string
	uiInstalled   bool
)

// InstallUiUpdater replaces the UI updater only when the external-ui settings
// change, and starts its download in the background: a config apply must not
// wait on the network, and a reload with the same settings must not fetch the
// UI again.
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
	go next.AutoDownloadUI()
}
