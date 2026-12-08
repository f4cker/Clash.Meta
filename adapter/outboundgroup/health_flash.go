package outboundgroup

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/metacubex/mihomo/common/buf"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

// Flash: url-test and fallback pick by test delay alone, so a node that
// answers the test URL but hangs real requests kept every new connection.
// Each node now keeps a record of real failures. A node that keeps failing,
// apart in time and on several targets, with no answer in between, is a
// suspect: new connections skip it while another node is alive, and after a
// cooldown only that node is tested again. If nothing answered anywhere
// meanwhile, the node is tested alone first, and one that fails it is left
// to the test results, then tested again once something answers. Late answers, and answers on connections opened
// before it was caught, do not clear a suspect. Established connections are left
// alone. The rules lean towards missing a bad node over flapping between good
// ones: what a dead target or a dead network does must not look like a bad
// node.
type healthSettings struct {
	// firstResponse is how long a written request may wait for its first
	// byte; past it the connection counts as failed, though it stays open,
	// and a byte that still comes takes the failure back.
	firstResponse time.Duration
	// fastClose: a connection closed this soon after the request is a target
	// refusing it, passed on by the node, not the node failing.
	fastClose time.Duration
	// window is how far back the failures of a node are counted.
	window time.Duration
	// spread: failures closer than this to the first of a run count as one,
	// so one burst of parallel connections is one failure.
	spread time.Duration
	// threshold separate failures, unless the group's max-failed-times says
	// otherwise, on targets different targets make a suspect.
	threshold int
	targets   int
	// cooldown is how long a suspect waits for its test; it doubles each
	// time the node falls back to suspect, up to maxCooldown, until a real
	// connection through it is answered.
	cooldown    time.Duration
	maxCooldown time.Duration
	// hold keeps the node a group moved to off a suspect, so that the group
	// does not flap back as soon as the suspect passes its test.
	hold time.Duration
}

var healthDefaults = healthSettings{
	firstResponse: 6 * time.Second,
	fastClose:     time.Second,
	window:        time.Minute,
	spread:        5 * time.Second,
	threshold:     3,
	targets:       3,
	cooldown:      30 * time.Second,
	maxCooldown:   10 * time.Minute,
	hold:          30 * time.Second,
}

// healthOverride replaces healthDefaults in tests.
var healthOverride atomic.Pointer[healthSettings]

func health() *healthSettings {
	if settings := healthOverride.Load(); settings != nil {
		return settings
	}
	return &healthDefaults
}

type healthFailure struct {
	id     uint64
	at     time.Time
	target string
}

type healthRecord struct {
	failures  []healthFailure
	suspect   bool
	suspectAt time.Time
	probeAt   time.Time
	probing   bool
	// confirming: the node met the rule with nothing answering anywhere, and
	// its test now says whether it or the network is at fault.
	confirming bool
	strikes    int
	struckAt   time.Time
	// retest, when set, tests the node again once anything has answered after
	// retestAfter: it failed its test while the network seemed down, and its
	// test results must not keep it dead once the network is back.
	retest      func(C.Proxy) bool
	retestAfter time.Time
}

type healthTracker struct {
	mu    sync.Mutex
	nodes map[C.Proxy]*healthRecord
	size  atomic.Int32
	// suspectSet is the current suspects, nil when there is none; it is
	// replaced, never changed, so readers need no lock.
	suspectSet atomic.Pointer[map[C.Proxy]struct{}]
	// nextProbe is the earliest test due, in Unix nanoseconds; 0 for none.
	nextProbe atomic.Int64
	// lastSuccess is when any tracked node last answered a real request.
	lastSuccess atomic.Int64
	lastID      atomic.Uint64
	// retests counts the records with a retest waiting.
	retests atomic.Int32
	// epoch moves whenever the suspects change, and generation on each reset,
	// which also ends every group's hold.
	epoch      atomic.Uint64
	generation atomic.Uint64
}

var nodeHealth = &healthTracker{nodes: map[C.Proxy]*healthRecord{}}

// ResetHealth forgets every node's failures and suspicions. The host calls it
// when the device moves to another network, where the old results no longer
// say anything about the nodes. Retests waiting for the network stay: the
// new network is what they wait for.
func ResetHealth() {
	nodeHealth.reset()
}

func (t *healthTracker) reset() {
	t.mu.Lock()
	nodes := map[C.Proxy]*healthRecord{}
	for proxy, record := range t.nodes {
		if record.retest != nil {
			nodes[proxy] = &healthRecord{retest: record.retest, retestAfter: record.retestAfter}
		}
	}
	t.nodes = nodes
	t.size.Store(int32(len(nodes)))
	t.generation.Add(1)
	t.publish(true)
	t.mu.Unlock()
}

// publish refreshes what readers see without the lock, and moves the epoch
// when the suspects changed; t.mu is held.
func (t *healthTracker) publish(changed bool) {
	var suspects map[C.Proxy]struct{}
	var next int64
	for proxy, record := range t.nodes {
		if !record.suspect {
			continue
		}
		if suspects == nil {
			suspects = map[C.Proxy]struct{}{}
		}
		suspects[proxy] = struct{}{}
		if at := record.probeAt.UnixNano(); !record.probing && (next == 0 || at < next) {
			next = at
		}
	}
	if suspects == nil {
		t.suspectSet.Store(nil)
	} else {
		t.suspectSet.Store(&suspects)
	}
	t.nextProbe.Store(next)
	t.size.Store(int32(len(t.nodes)))
	if changed {
		t.epoch.Add(1)
	}
}

func (t *healthTracker) cooldown(strikes int) time.Duration {
	cooldown := health().cooldown
	for i := 1; i < strikes && cooldown < health().maxCooldown; i++ {
		cooldown *= 2
	}
	if cooldown > health().maxCooldown {
		cooldown = health().maxCooldown
	}
	return cooldown
}

// separate counts the failures that are not part of an earlier one's burst.
func separate(failures []healthFailure) int {
	count := 0
	var start time.Time
	for _, failure := range failures {
		if count == 0 || failure.at.Sub(start) >= health().spread {
			count++
			start = failure.at
		}
	}
	return count
}

// failure counts a failure of proxy and returns its id. confirm, when set,
// tests proxy alone; it is asked before a node becomes a suspect while
// nothing has answered through any node since its first failure, as then the
// network may be what fails. Nothing here clears another node's suspicion,
// so two nodes failing together cannot take turns.
func (t *healthTracker) failure(proxy C.Proxy, target string, threshold int, reason string, confirm func(C.Proxy) bool) uint64 {
	now := time.Now()
	id := t.lastID.Add(1)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.prune(now)
	record := t.nodes[proxy]
	if record == nil {
		record = &healthRecord{}
		t.nodes[proxy] = record
		t.size.Store(int32(len(t.nodes)))
	}
	if record.suspect || record.confirming {
		return id
	}
	kept := record.failures[:0]
	for _, failure := range record.failures {
		if now.Sub(failure.at) < health().window {
			kept = append(kept, failure)
		}
	}
	record.failures = append(kept, healthFailure{id: id, at: now, target: target})
	targets := map[string]struct{}{}
	for _, failure := range record.failures {
		targets[failure.target] = struct{}{}
	}
	failures := separate(record.failures)
	log.Debugln("[Health] %s failed on %s (%s): %d separate failures in window", proxy.Name(), target, reason, failures)
	if failures < threshold || len(targets) < health().targets {
		return id
	}
	first := record.failures[0].at
	record.failures = nil
	if confirm == nil || t.lastSuccess.Load() > first.UnixNano() {
		t.suspect(proxy, record, now)
		return id
	}
	record.confirming = true
	go t.confirm(proxy, confirm)
	return id
}

// confirm tests proxy alone after it met the rule with nothing answering. A
// pass, or a fail while another node answered, is the node's fault. A fail
// with nothing answering is left to the test results, and the node is tested
// again once something answers, so that a failure of the network does not
// keep it dead in its test history.
func (t *healthTracker) confirm(proxy C.Proxy, test func(C.Proxy) bool) {
	started := time.Now().UnixNano()
	passed := test(proxy)
	t.mu.Lock()
	record := t.nodes[proxy]
	if record == nil || !record.confirming {
		t.mu.Unlock()
		return
	}
	record.confirming = false
	switch {
	case passed || t.lastSuccess.Load() > started:
		t.suspect(proxy, record, time.Now())
	default:
		log.Warnln("[Health] %s failed real requests and its test, with nothing answering meanwhile; testing it again once something answers", proxy.Name())
		if record.retest == nil {
			t.retests.Add(1)
		}
		record.retest = test
		record.retestAfter = time.Unix(0, started)
	}
	t.mu.Unlock()
	t.runRetests()
}

// runRetests starts the retests whose wait for an answer is over.
func (t *healthTracker) runRetests() {
	if t.retests.Load() == 0 {
		return
	}
	last := t.lastSuccess.Load()
	t.mu.Lock()
	var due []C.Proxy
	var tests []func(C.Proxy) bool
	for proxy, record := range t.nodes {
		if record.retest != nil && last > record.retestAfter.UnixNano() {
			due = append(due, proxy)
			tests = append(tests, record.retest)
			record.retest = nil
			t.retests.Add(-1)
		}
	}
	t.mu.Unlock()
	for i, proxy := range due {
		proxy, test := proxy, tests[i]
		log.Infoln("[Health] something answered again; testing %s again", proxy.Name())
		go test(proxy)
	}
}

// suspect makes proxy a suspect; t.mu is held.
func (t *healthTracker) suspect(proxy C.Proxy, record *healthRecord, now time.Time) {
	record.suspect = true
	record.suspectAt = now
	record.strikes++
	record.struckAt = now
	cooldown := t.cooldown(record.strikes)
	record.probeAt = now.Add(cooldown)
	t.publish(true)
	log.Warnln("[Health] avoiding %s for new connections after repeated failures; testing it again in %s", proxy.Name(), cooldown)
}

// prune drops what no longer says anything: failures past the window and
// strikes older than a few cooldowns. A suspect no group has come to test,
// as after a reload or a provider update replaced it, stops being one but
// keeps its strikes. t.mu is held.
func (t *healthTracker) prune(now time.Time) {
	changed := false
	for proxy, record := range t.nodes {
		if record.probing || record.confirming || record.retest != nil {
			continue
		}
		if record.suspect {
			if now.Sub(record.probeAt) < health().cooldown {
				continue
			}
			record.suspect = false
			changed = true
		}
		if n := len(record.failures); n != 0 && now.Sub(record.failures[n-1].at) < health().window {
			continue
		}
		if record.strikes > 0 && now.Sub(record.struckAt) < 3*health().maxCooldown {
			continue
		}
		delete(t.nodes, proxy)
	}
	t.publish(changed)
}

// success is a first byte that came through proxy in time on a connection
// dialed at dialedAt. It forgets the node's failures, but a suspicion only
// goes for a connection dialed after it began; strikes stay until they age.
func (t *healthTracker) success(proxy C.Proxy, dialedAt time.Time) {
	t.lastSuccess.Store(time.Now().UnixNano())
	t.runRetests()
	if t.size.Load() == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	record := t.nodes[proxy]
	if record == nil {
		return
	}
	record.failures = nil
	// A test still running to confirm the failures has nothing to confirm.
	record.confirming = false
	if record.suspect && dialedAt.After(record.suspectAt) {
		record.suspect = false
		t.publish(true)
		log.Infoln("[Health] %s answered a real request; no longer avoided", proxy.Name())
	}
	if !record.suspect && !record.probing && record.retest == nil && record.strikes == 0 {
		delete(t.nodes, proxy)
		t.size.Store(int32(len(t.nodes)))
	}
}

// lateAnswer is a first byte that came after the failure id was counted for
// it: that failure goes, and nothing else.
func (t *healthTracker) lateAnswer(proxy C.Proxy, id uint64) {
	t.lastSuccess.Store(time.Now().UnixNano())
	t.runRetests()
	t.mu.Lock()
	defer t.mu.Unlock()
	record := t.nodes[proxy]
	if record == nil {
		return
	}
	for i, failure := range record.failures {
		if failure.id == id {
			record.failures = append(record.failures[:i], record.failures[i+1:]...)
			break
		}
	}
	if !record.suspect && !record.probing && !record.confirming && record.retest == nil && record.strikes == 0 && len(record.failures) == 0 {
		delete(t.nodes, proxy)
		t.size.Store(int32(len(t.nodes)))
	}
}

// suspects is the set of nodes new connections skip, nil when there is none.
// The caller must not change it.
func (t *healthTracker) suspects() map[C.Proxy]struct{} {
	if set := t.suspectSet.Load(); set != nil {
		return *set
	}
	return nil
}

func (t *healthTracker) isSuspect(proxy C.Proxy) bool {
	_, ok := t.suspects()[proxy]
	return ok
}

// claimProbes returns the members whose cooldown is over, marked so that only
// one test of each runs.
func (t *healthTracker) claimProbes(members func() []C.Proxy) []C.Proxy {
	next := t.nextProbe.Load()
	if next == 0 || time.Now().UnixNano() < next {
		return nil
	}
	t.mu.Lock()
	t.prune(time.Now())
	due := t.nextProbe.Load() != 0 && time.Now().UnixNano() >= t.nextProbe.Load()
	t.mu.Unlock()
	if !due {
		return nil
	}
	proxies := members()
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	var claimed []C.Proxy
	for _, proxy := range proxies {
		record := t.nodes[proxy]
		if record != nil && record.suspect && !record.probing && !now.Before(record.probeAt) {
			record.probing = true
			claimed = append(claimed, proxy)
		}
	}
	if len(claimed) != 0 {
		t.publish(false)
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
	changed := record.suspect && passed
	if changed {
		// Strikes stay, so a node that passes its tests but keeps failing
		// real requests waits longer each time it is caught again.
		record.suspect = false
		record.failures = nil
		log.Infoln("[Health] %s passed its test; new connections may use it again", proxy.Name())
	} else if record.suspect {
		record.probeAt = time.Now().Add(t.cooldown(record.strikes))
	}
	t.publish(changed)
}

// healthThresholdFor is the number of separate failures that make a suspect
// in a group with this max-failed-times; one slow response is never enough.
func healthThresholdFor(maxFailedTimes int) int {
	if maxFailedTimes <= 0 {
		return health().threshold
	}
	if maxFailedTimes < 2 {
		return 2
	}
	return maxFailedTimes
}

// healthTracked says whether a member is judged by its failures. A group
// member is not: an auto group moves off a failing node by itself, and a
// select group is a choice the user made.
func healthTracked(proxy C.Proxy) bool {
	switch proxy.Type() {
	case C.Direct, C.Compatible, C.Reject, C.Pass, C.RejectDrop,
		C.Selector, C.URLTest, C.Fallback, C.LoadBalance:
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

// healthLocalError is an error that says the device, not the node, is cut
// off: no route, no usable address, or the node's server not resolving.
func healthLocalError(err error) bool {
	for _, errno := range []syscall.Errno{syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.ENETDOWN, syscall.EADDRNOTAVAIL} {
		if errors.Is(err, errno) {
			return true
		}
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) || errors.Is(err, resolver.ErrIPNotFound) || errors.Is(err, resolver.ErrIPVersion) || errors.Is(err, resolver.ErrIPv6Disabled) {
		return true
	}
	message := err.Error()
	for _, local := range []string{"network is unreachable", "no route to host", "all DNS requests failed", "no such host"} {
		if strings.Contains(message, local) {
			return true
		}
	}
	return false
}

// healthLocalClose is a read or write error the local side caused.
func healthLocalClose(err error) bool {
	var timeout interface{ Timeout() bool }
	return errors.Is(err, net.ErrClosed) || (errors.As(err, &timeout) && timeout.Timeout())
}

// healthPick is how url-test and fallback share the failure records.
type healthPick struct {
	mu         sync.Mutex
	held       C.Proxy
	heldUntil  time.Time
	generation uint64
}

// usable drops the suspects from proxies, unless no other member is alive,
// when the group picks as it always did.
func (h *healthPick) usable(proxies []C.Proxy, suspects map[C.Proxy]struct{}, testURL string) ([]C.Proxy, bool) {
	if len(suspects) == 0 {
		return proxies, false
	}
	usable := make([]C.Proxy, 0, len(proxies))
	alive := false
	for _, proxy := range proxies {
		if _, ok := suspects[proxy]; !ok {
			usable = append(usable, proxy)
			alive = alive || proxy.AliveForTestUrl(testURL)
		}
	}
	if !alive {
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
		h.held, h.heldUntil, h.generation = proxy, time.Now().Add(health().hold), generation
	}
	h.mu.Unlock()
}

func (h *healthPick) release() {
	h.mu.Lock()
	h.held = nil
	h.mu.Unlock()
}

// testAlone tests proxy by itself with the group's test URL.
func (gb *GroupBase) testAlone(proxy C.Proxy) bool {
	status, _ := utils.NewUnsignedRanges[uint16](gb.healthStatus)
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(gb.testTimeout)*time.Millisecond)
	defer cancel()
	_, err := proxy.URLTest(ctx, gb.healthURL, status)
	return err == nil && proxy.AliveForTestUrl(gb.healthURL)
}

// probeSuspects tests, once each, the suspects among the group's members
// whose cooldown is over.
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

// healthDialFailed counts a failed dial against proxy, unless the error is the
// local network's, or, for an HTTP or SOCKS5 node, the target's: those report
// a target they cannot reach as a failed handshake.
func (gb *GroupBase) healthDialFailed(proxy C.Proxy, metadata *C.Metadata, err error) {
	if !healthTracked(proxy) || errors.Is(err, C.ErrNotSupport) || errors.Is(err, context.Canceled) || healthLocalError(err) {
		return
	}
	switch proxy.Type() {
	case C.Http, C.Socks5:
		if !strings.Contains(err.Error(), " connect error: ") {
			return
		}
	}
	_ = nodeHealth.failure(proxy, healthTarget(metadata), gb.healthThreshold, err.Error(), gb.testAlone)
}

// watchFirstResponse reports how the first exchange on c went: an error on the
// first write, nothing read back within firstResponse of it, or the
// connection closed after fastClose with nothing read, is a failure of
// proxy; a byte read is a success, even after the deadline. Closing c first
// counts as neither, and what comes after the first byte is never looked at.
func (gb *GroupBase) watchFirstResponse(c C.Conn, proxy C.Proxy, metadata *C.Metadata) C.Conn {
	if !healthTracked(proxy) {
		return c
	}
	return &healthConn{
		Conn:     c,
		group:    gb,
		proxy:    proxy,
		target:   healthTarget(metadata),
		dialedAt: time.Now(),
	}
}

const (
	healthIdle int32 = iota
	healthWaiting
	healthLate
	healthDone
)

type healthConn struct {
	C.Conn
	group    *GroupBase
	proxy    C.Proxy
	target   string
	dialedAt time.Time

	state   atomic.Int32
	closed  atomic.Bool
	written atomic.Bool
	// timerMu guards the fields below.
	timerMu   sync.Mutex
	timer     *time.Timer
	writtenAt time.Time
	lateID    uint64
}

func (c *healthConn) fail(reason string) uint64 {
	return nodeHealth.failure(c.proxy, c.target, c.group.healthThreshold, reason, c.group.testAlone)
}

func (c *healthConn) stopTimer() {
	c.timerMu.Lock()
	if c.timer != nil {
		c.timer.Stop()
	}
	c.timerMu.Unlock()
}

func (c *healthConn) wrote(n int, err error) {
	if c.written.Load() || (n == 0 && err == nil) {
		return
	}
	if err != nil && n == 0 {
		c.written.Store(true)
		if c.state.CompareAndSwap(healthIdle, healthDone) && !c.closed.Load() && !healthLocalClose(err) && !healthLocalError(err) {
			c.fail(err.Error())
		}
		return
	}
	c.written.Store(true)
	c.timerMu.Lock()
	defer c.timerMu.Unlock()
	if !c.state.CompareAndSwap(healthIdle, healthWaiting) {
		return
	}
	c.writtenAt = time.Now()
	c.timer = time.AfterFunc(health().firstResponse, func() {
		c.timerMu.Lock()
		defer c.timerMu.Unlock()
		if c.state.CompareAndSwap(healthWaiting, healthLate) && !c.closed.Load() {
			c.lateID = c.fail("no response")
		}
	})
}

func (c *healthConn) read(n int, err error) {
	state := c.state.Load()
	if state == healthDone {
		return
	}
	if n > 0 {
		switch c.state.Swap(healthDone) {
		case healthLate:
			c.timerMu.Lock()
			id := c.lateID
			c.timerMu.Unlock()
			nodeHealth.lateAnswer(c.proxy, id)
		case healthIdle, healthWaiting:
			c.stopTimer()
			nodeHealth.success(c.proxy, c.dialedAt)
		}
		return
	}
	if err == nil || c.closed.Load() || healthLocalClose(err) {
		return
	}
	if state == healthLate {
		c.state.Store(healthDone)
		return
	}
	if state != healthWaiting {
		return
	}
	c.timerMu.Lock()
	quick := time.Since(c.writtenAt) < health().fastClose
	c.timerMu.Unlock()
	if c.state.CompareAndSwap(healthWaiting, healthDone) {
		c.stopTimer()
		if !quick {
			c.fail(err.Error())
		}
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
	if state := c.state.Swap(healthDone); state == healthWaiting {
		c.stopTimer()
	}
	return c.Conn.Close()
}

func (c *healthConn) Upstream() any { return c.Conn }

func (c *healthConn) ReaderReplaceable() bool { return c.state.Load() == healthDone }

func (c *healthConn) WriterReplaceable() bool { return c.written.Load() }

func (c *healthConn) ReaderPossiblyReplaceable() bool { return c.state.Load() != healthDone }

func (c *healthConn) WriterPossiblyReplaceable() bool { return !c.written.Load() }
