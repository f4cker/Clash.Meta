package outboundgroup

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/buf"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

// Flash: url-test and fallback pick by test delay alone, so a node that
// answers the test URL but hangs real requests kept every new connection.
// Each member now keeps a record of real failures: a dial or first-write
// error, or a request written with no byte back in time. A member that fails
// often enough, on more than one target, is a suspect: new connections skip
// it while another member is usable, and after a cooldown only that member is
// tested again. Established connections are left alone.
var (
	// healthFirstResponse is how long a written request may wait for its first
	// byte; past it the connection counts as failed, though it stays open.
	healthFirstResponse = 6 * time.Second
	// healthWindow is how far back the failures of a member are counted.
	healthWindow = time.Minute
	// healthThreshold failures, unless the group's max-failed-times says
	// otherwise, on healthTargets different targets make a member a suspect.
	healthThreshold = 3
	healthTargets   = 2
	// healthCooldown is how long a suspect waits for its test; it doubles each
	// time the member falls back to suspect, up to healthMaxCooldown, until a
	// real connection through it succeeds.
	healthCooldown    = 30 * time.Second
	healthMaxCooldown = 10 * time.Minute
	// healthHold keeps the member a group moved to off a suspect, so that the
	// group does not flap back as soon as the suspect passes its test.
	healthHold = 30 * time.Second
)

type healthFailure struct {
	at     time.Time
	target string
}

type healthRecord struct {
	failures []healthFailure
	suspect  bool
	probeAt  time.Time
	probing  bool
	strikes  int
	struckAt time.Time
}

type healthTracker struct {
	mu    sync.Mutex
	nodes map[C.Proxy]*healthRecord
	size  atomic.Int32
	// epoch moves whenever a member becomes or stops being a suspect, and
	// generation on each reset, which also ends every group's hold.
	epoch      atomic.Uint64
	generation atomic.Uint64
}

var nodeHealth = &healthTracker{nodes: map[C.Proxy]*healthRecord{}}

// ResetHealth forgets every member's failures and suspicions. The host calls
// it when the device moves to another network, where the old results no
// longer say anything about the members.
func ResetHealth() {
	nodeHealth.reset()
}

func (t *healthTracker) reset() {
	t.mu.Lock()
	t.nodes = map[C.Proxy]*healthRecord{}
	t.size.Store(0)
	t.mu.Unlock()
	t.generation.Add(1)
	t.epoch.Add(1)
}

func (t *healthTracker) cooldown(strikes int) time.Duration {
	cooldown := healthCooldown
	for i := 1; i < strikes && cooldown < healthMaxCooldown; i++ {
		cooldown *= 2
	}
	if cooldown > healthMaxCooldown {
		cooldown = healthMaxCooldown
	}
	return cooldown
}

func (t *healthTracker) failure(proxy C.Proxy, target string, threshold int, reason string) {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.prune(now)
	record := t.nodes[proxy]
	if record == nil {
		record = &healthRecord{}
		t.nodes[proxy] = record
		t.size.Store(int32(len(t.nodes)))
	}
	if record.suspect {
		return
	}
	kept := record.failures[:0]
	for _, failure := range record.failures {
		if now.Sub(failure.at) < healthWindow {
			kept = append(kept, failure)
		}
	}
	record.failures = append(kept, healthFailure{at: now, target: target})
	targets := map[string]struct{}{}
	for _, failure := range record.failures {
		targets[failure.target] = struct{}{}
	}
	log.Debugln("[Health] %s failed on %s (%s): %d in window", proxy.Name(), target, reason, len(record.failures))
	if len(record.failures) < threshold || len(targets) < healthTargets {
		return
	}
	record.suspect = true
	record.failures = nil
	record.strikes++
	record.struckAt = now
	cooldown := t.cooldown(record.strikes)
	record.probeAt = now.Add(cooldown)
	t.epoch.Add(1)
	log.Warnln("[Health] avoiding %s for new connections after %d failures on %d targets; testing it again in %s",
		proxy.Name(), threshold, len(targets), cooldown)
}

// prune drops the records that no longer say anything: failures all past the
// window, and strikes older than a few cooldowns.
func (t *healthTracker) prune(now time.Time) {
	for proxy, record := range t.nodes {
		if record.suspect || record.probing {
			continue
		}
		if n := len(record.failures); n != 0 && now.Sub(record.failures[n-1].at) < healthWindow {
			continue
		}
		if record.strikes != 0 && now.Sub(record.struckAt) < 3*healthMaxCooldown {
			continue
		}
		delete(t.nodes, proxy)
	}
	t.size.Store(int32(len(t.nodes)))
}

// success forgets what a member did wrong: a real response came through it.
func (t *healthTracker) success(proxy C.Proxy) {
	if t.size.Load() == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	record := t.nodes[proxy]
	if record == nil || record.probing {
		return
	}
	delete(t.nodes, proxy)
	t.size.Store(int32(len(t.nodes)))
	if record.suspect {
		t.epoch.Add(1)
		log.Infoln("[Health] %s answered a real request; no longer avoided", proxy.Name())
	}
}

// suspects is the set of members new connections skip, nil when there is none.
func (t *healthTracker) suspects() map[C.Proxy]struct{} {
	if t.size.Load() == 0 {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	var suspects map[C.Proxy]struct{}
	for proxy, record := range t.nodes {
		if record.suspect {
			if suspects == nil {
				suspects = map[C.Proxy]struct{}{}
			}
			suspects[proxy] = struct{}{}
		}
	}
	return suspects
}

func (t *healthTracker) isSuspect(proxy C.Proxy) bool {
	if t.size.Load() == 0 {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	record := t.nodes[proxy]
	return record != nil && record.suspect
}

// claimProbes returns the members of proxies whose cooldown is over, marked so
// that only one test of each runs.
func (t *healthTracker) claimProbes(proxies func() []C.Proxy) []C.Proxy {
	if t.size.Load() == 0 {
		return nil
	}
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	due := false
	for _, record := range t.nodes {
		if record.suspect && !record.probing && !now.Before(record.probeAt) {
			due = true
			break
		}
	}
	if !due {
		return nil
	}
	var claimed []C.Proxy
	for _, proxy := range proxies() {
		record := t.nodes[proxy]
		if record != nil && record.suspect && !record.probing && !now.Before(record.probeAt) {
			record.probing = true
			claimed = append(claimed, proxy)
		}
	}
	return claimed
}

func (t *healthTracker) probed(proxy C.Proxy, passed bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	record := t.nodes[proxy]
	if record == nil {
		return
	}
	record.probing = false
	if !record.suspect {
		return
	}
	if passed {
		// strikes stay, so a member that only passes tests waits longer each
		// time it is caught again.
		record.suspect = false
		record.failures = nil
		t.epoch.Add(1)
		log.Infoln("[Health] %s passed its test; new connections may use it again", proxy.Name())
		return
	}
	record.probeAt = time.Now().Add(t.cooldown(record.strikes))
}

// healthThresholdFor is the number of failures that make a suspect in a group
// with this max-failed-times; one slow response is never enough.
func healthThresholdFor(maxFailedTimes int) int {
	if maxFailedTimes <= 0 {
		return healthThreshold
	}
	if maxFailedTimes < 2 {
		return 2
	}
	return maxFailedTimes
}

func healthTracked(proxy C.Proxy) bool {
	switch proxy.Type() {
	case C.Direct, C.Compatible, C.Reject, C.Pass, C.RejectDrop:
		return false
	}
	return true
}

func healthTarget(metadata *C.Metadata) string {
	if metadata == nil {
		return ""
	}
	if metadata.Host != "" {
		return metadata.Host
	}
	return metadata.DstIP.String()
}

// healthPick is how url-test and fallback share the failure records.
type healthPick struct {
	mu         sync.Mutex
	held       C.Proxy
	heldUntil  time.Time
	generation uint64
}

// usable drops the suspects from proxies, unless that leaves none, when the
// group picks as it always did.
func (h *healthPick) usable(proxies []C.Proxy, suspects map[C.Proxy]struct{}) ([]C.Proxy, bool) {
	if len(suspects) == 0 {
		return proxies, false
	}
	usable := make([]C.Proxy, 0, len(proxies))
	for _, proxy := range proxies {
		if _, ok := suspects[proxy]; !ok {
			usable = append(usable, proxy)
		}
	}
	if len(usable) == 0 {
		return proxies, false
	}
	return usable, len(usable) != len(proxies)
}

// holding is the member the group moved to off a suspect, while the hold lasts
// and that member is still listed, alive and trusted.
func (h *healthPick) holding(proxies []C.Proxy, testURL string) C.Proxy {
	h.mu.Lock()
	held, until, generation := h.held, h.heldUntil, h.generation
	h.mu.Unlock()
	if held == nil || generation != nodeHealth.generation.Load() || time.Now().After(until) ||
		!held.AliveForTestUrl(testURL) || nodeHealth.isSuspect(held) {
		return nil
	}
	for _, proxy := range proxies {
		if proxy == held {
			return held
		}
	}
	return nil
}

func (h *healthPick) hold(proxy C.Proxy) {
	h.mu.Lock()
	generation := nodeHealth.generation.Load()
	if h.held != proxy || h.generation != generation || time.Now().After(h.heldUntil) {
		h.held, h.heldUntil, h.generation = proxy, time.Now().Add(healthHold), generation
	}
	h.mu.Unlock()
}

func (h *healthPick) release() {
	h.mu.Lock()
	h.held = nil
	h.mu.Unlock()
}

// probe tests, one by one and only once each, the suspects among proxies whose
// cooldown is over.
func (gb *GroupBase) probeSuspects(testURL, expectedStatus string) {
	claimed := nodeHealth.claimProbes(func() []C.Proxy { return gb.GetProxies(false) })
	if len(claimed) == 0 {
		return
	}
	status, _ := utils.NewUnsignedRanges[uint16](expectedStatus)
	timeout := time.Duration(gb.testTimeout) * time.Millisecond
	for _, proxy := range claimed {
		proxy := proxy
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			_, err := proxy.URLTest(ctx, testURL, status)
			nodeHealth.probed(proxy, err == nil && proxy.AliveForTestUrl(testURL))
		}()
	}
}

func (gb *GroupBase) healthDialFailed(proxy C.Proxy, metadata *C.Metadata, err error) {
	if !healthTracked(proxy) || errors.Is(err, C.ErrNotSupport) || errors.Is(err, context.Canceled) {
		return
	}
	nodeHealth.failure(proxy, healthTarget(metadata), gb.healthThreshold, err.Error())
}

// watchFirstResponse reports how the first exchange on c went: an error on the
// first write, or nothing read back within healthFirstResponse of it, is a
// failure of proxy; the first byte read is a success. Closing c first counts
// as neither, and what comes after the first byte is never looked at.
func (gb *GroupBase) watchFirstResponse(c C.Conn, proxy C.Proxy, metadata *C.Metadata) C.Conn {
	if !healthTracked(proxy) {
		return c
	}
	return &healthConn{
		Conn:      c,
		proxy:     proxy,
		target:    healthTarget(metadata),
		threshold: gb.healthThreshold,
	}
}

const (
	healthIdle int32 = iota
	healthWaiting
	healthDone
)

type healthConn struct {
	C.Conn
	proxy     C.Proxy
	target    string
	threshold int

	state   atomic.Int32
	closed  atomic.Bool
	written atomic.Bool
	timerMu sync.Mutex
	timer   *time.Timer
}

func (c *healthConn) fail(reason string) {
	nodeHealth.failure(c.proxy, c.target, c.threshold, reason)
}

func (c *healthConn) stopTimer() {
	c.timerMu.Lock()
	if c.timer != nil {
		c.timer.Stop()
	}
	c.timerMu.Unlock()
}

func (c *healthConn) wrote(n int, err error) {
	if c.written.Load() {
		return
	}
	if err != nil && n == 0 {
		c.written.Store(true)
		if c.state.CompareAndSwap(healthIdle, healthDone) && !c.closed.Load() {
			c.fail(err.Error())
		}
		return
	}
	c.written.Store(true)
	if !c.state.CompareAndSwap(healthIdle, healthWaiting) {
		return
	}
	c.timerMu.Lock()
	c.timer = time.AfterFunc(healthFirstResponse, func() {
		if c.state.CompareAndSwap(healthWaiting, healthDone) && !c.closed.Load() {
			c.fail("no response")
		}
	})
	c.timerMu.Unlock()
}

func (c *healthConn) read(n int, err error) {
	if c.state.Load() == healthDone {
		return
	}
	if n > 0 {
		if c.state.Swap(healthDone) != healthDone {
			c.stopTimer()
			nodeHealth.success(c.proxy)
		}
		return
	}
	if err == nil || c.closed.Load() {
		return
	}
	// A request answered by the connection closing or resetting: a deadline
	// the local side set is not the member's fault.
	var timeout interface{ Timeout() bool }
	if errors.As(err, &timeout) && timeout.Timeout() {
		return
	}
	if c.state.CompareAndSwap(healthWaiting, healthDone) {
		c.stopTimer()
		c.fail(err.Error())
	}
}

func (c *healthConn) Read(b []byte) (n int, err error) {
	n, err = c.Conn.Read(b)
	c.read(n, err)
	return
}

func (c *healthConn) ReadBuffer(buffer *buf.Buffer) error {
	start := buffer.Len()
	err := c.Conn.ReadBuffer(buffer)
	c.read(buffer.Len()-start, err)
	return err
}

func (c *healthConn) Write(b []byte) (n int, err error) {
	n, err = c.Conn.Write(b)
	c.wrote(n, err)
	return
}

func (c *healthConn) WriteBuffer(buffer *buf.Buffer) error {
	n := buffer.Len()
	err := c.Conn.WriteBuffer(buffer)
	if err != nil {
		n = 0
	}
	c.wrote(n, err)
	return err
}

func (c *healthConn) Close() error {
	c.closed.Store(true)
	if c.state.Swap(healthDone) == healthWaiting {
		c.stopTimer()
	}
	return c.Conn.Close()
}

func (c *healthConn) Upstream() any { return c.Conn }

func (c *healthConn) ReaderReplaceable() bool { return c.state.Load() == healthDone }

func (c *healthConn) WriterReplaceable() bool { return c.written.Load() }

func (c *healthConn) ReaderPossiblyReplaceable() bool { return c.state.Load() != healthDone }

func (c *healthConn) WriterPossiblyReplaceable() bool { return !c.written.Load() }
