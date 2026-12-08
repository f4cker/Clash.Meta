//go:build with_gvisor && !no_tailscale

package outbound

import (
	"testing"

	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/tailscale/health"
)

func TestTailscaleHealthIsKeptAndHandedToTheHook(t *testing.T) {
	C.SetHomeDir(t.TempDir())
	node := newTestTailscale(t, "health-test", "health-test")
	if node.Health() != nil {
		t.Fatal("a node that reported nothing has a health state")
	}
	var seen []*health.State
	previous := TailscaleHealthHook
	TailscaleHealthHook = func(got *Tailscale, state *health.State) {
		if got != node {
			t.Fatalf("hook called for %v", got)
		}
		seen = append(seen, state)
	}
	t.Cleanup(func() { TailscaleHealthHook = previous })

	broken := &health.State{Warnings: map[health.WarnableCode]health.UnhealthyState{
		"no-derp-home": {WarnableCode: "no-derp-home", Severity: health.SeverityMedium, Title: "No home relay server"},
	}}
	node.observeHealth(broken)
	healthy := &health.State{}
	node.observeHealth(healthy)

	if len(seen) != 2 || seen[0] != broken || seen[1] != healthy {
		t.Fatalf("hook saw %v", seen)
	}
	if node.Health() != healthy {
		t.Fatalf("Health() = %v, want the last state", node.Health())
	}
}
