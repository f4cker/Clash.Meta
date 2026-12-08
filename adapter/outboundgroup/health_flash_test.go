package outboundgroup

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/require"
)

// fakeNode is an HTTP CONNECT proxy. It passes the test URL through, after
// testDelay; any other target is echoed, or, when hang is set, accepted and
// read but never answered. Some targets act as the target would, whatever
// the node: "bad.*" is refused with a 502, "refuse.*" is closed at once,
// "blackhole.*" is never answered and "slow.*" is answered after lateDelay.
type fakeNode struct {
	t         *testing.T
	listener  net.Listener
	testAddr  string
	testDelay time.Duration
	lateDelay time.Duration
	hang      atomic.Bool
	tests     atomic.Int32

	mu       sync.Mutex
	received map[string]string
	conns    []net.Conn
}

func newFakeNode(t *testing.T, testAddr string, testDelay time.Duration) *fakeNode {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	node := &fakeNode{t: t, listener: listener, testAddr: testAddr, testDelay: testDelay, received: map[string]string{}}
	t.Cleanup(func() {
		_ = listener.Close()
		node.mu.Lock()
		defer node.mu.Unlock()
		for _, conn := range node.conns {
			_ = conn.Close()
		}
	})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			node.mu.Lock()
			node.conns = append(node.conns, conn)
			node.mu.Unlock()
			go node.serve(conn)
		}
	}()
	return node
}

func (n *fakeNode) serve(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	req, err := http.ReadRequest(reader)
	if err != nil || req.Method != http.MethodConnect {
		return
	}
	target := req.Host
	if target == n.testAddr {
		n.tests.Add(1)
		time.Sleep(n.testDelay)
		upstream, err := net.Dial("tcp", target)
		if err != nil {
			return
		}
		defer upstream.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() { _, _ = io.Copy(upstream, reader) }()
		_, _ = io.Copy(conn, upstream)
		return
	}
	if strings.HasPrefix(target, "bad.") {
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
	if strings.HasPrefix(target, "refuse.") {
		return
	}
	hang := n.hang.Load() || strings.HasPrefix(target, "blackhole.")
	buffer := make([]byte, 1024)
	for {
		read, err := reader.Read(buffer)
		if read > 0 {
			n.mu.Lock()
			n.received[target] += string(buffer[:read])
			n.mu.Unlock()
			if strings.HasPrefix(target, "slow.") {
				time.Sleep(n.lateDelay)
			}
			if !hang {
				if _, err := conn.Write(buffer[:read]); err != nil {
					return
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func (n *fakeNode) got(target string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.received[target+":443"]
}

func (n *fakeNode) proxy(name string) C.Proxy {
	port := n.listener.Addr().(*net.TCPAddr).Port
	out, err := outbound.NewHttp(outbound.HttpOption{Name: name, Server: "127.0.0.1", Port: port})
	require.NoError(n.t, err)
	return adapter.NewProxy(out)
}

// mountProvider stands in for a mounted subscription: a file provider whose
// health check tests every node it holds, and counts how often it is asked.
type mountProvider struct {
	fakeProvider
	url    string
	checks atomic.Int32
}

func (m *mountProvider) HealthCheck() {
	m.checks.Add(1)
	for _, proxy := range m.proxies {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = proxy.URLTest(ctx, m.url, nil)
		cancel()
	}
}

func (m *mountProvider) RegisterHealthCheckTask(string, utils.IntRanges[uint16], string, uint) {}

type healthFixture struct {
	t        *testing.T
	testURL  string
	a, b     *fakeNode
	proxyA   C.Proxy
	proxyB   C.Proxy
	group    ProxyGroup
	dialer   C.ProxyAdapter
	provider *mountProvider
}

func fastHealthTimings(t *testing.T) {
	setHealth(t, func(s *healthSettings) {
		s.firstResponse = 150 * time.Millisecond
		s.cooldown = 400 * time.Millisecond
		s.hold = 1500 * time.Millisecond
		s.spread = 100 * time.Millisecond
		s.fastClose = 50 * time.Millisecond
	})
	ResetHealth()
	t.Cleanup(func() {
		healthOverride.Store(nil)
		ResetHealth()
	})
}

// setHealth changes the settings for the rest of the test.
func setHealth(t *testing.T, change func(*healthSettings)) {
	t.Helper()
	settings := *health()
	change(&settings)
	healthOverride.Store(&settings)
}

// markSuspect makes proxy a suspect whose test is due at probeAt.
func markSuspect(proxy C.Proxy, probeAt time.Time) {
	nodeHealth.mu.Lock()
	defer nodeHealth.mu.Unlock()
	nodeHealth.nodes[proxy] = &healthRecord{suspect: true, suspectAt: time.Now(), probeAt: probeAt, strikes: 1, struckAt: time.Now()}
	nodeHealth.publish()
}

func hasRecord(proxy C.Proxy) bool {
	nodeHealth.mu.Lock()
	defer nodeHealth.mu.Unlock()
	_, ok := nodeHealth.nodes[proxy]
	return ok
}

// newHealthFixture builds a group of type kind over A, which answers the test
// URL first but hangs everything else, and B, which is healthy; fromProvider
// puts them in a mounted provider instead of the group's own proxies.
func newHealthFixture(t *testing.T, kind string, fromProvider bool) *healthFixture {
	fastHealthTimings(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	testAddr := strings.TrimPrefix(server.URL, "http://")
	f := &healthFixture{t: t, testURL: server.URL + "/generate_204"}
	f.a = newFakeNode(t, testAddr, 0)
	f.b = newFakeNode(t, testAddr, 40*time.Millisecond)
	f.a.lateDelay = 2 * health().firstResponse
	f.a.hang.Store(true)
	f.proxyA, f.proxyB = f.a.proxy("A"), f.b.proxy("B")

	config := map[string]any{"name": "Auto", "type": kind, "url": f.testURL}
	proxyMap := map[string]C.Proxy{"COMPATIBLE": namedProxy("COMPATIBLE"), "A": f.proxyA, "B": f.proxyB}
	providersMap := map[string]P.ProxyProvider{}
	if fromProvider {
		f.provider = &mountProvider{
			fakeProvider: fakeProvider{name: "flash-mount-1", proxies: []C.Proxy{f.proxyA, f.proxyB}},
			url:          f.testURL,
		}
		providersMap["flash-mount-1"] = f.provider
		config["use"] = []any{"flash-mount-1"}
	} else {
		config["proxies"] = []any{"A", "B"}
	}
	group, err := ParseProxyGroup(config, proxyMap, providersMap, nil, nil)
	require.NoError(t, err)
	f.group = group
	f.dialer = group.(C.ProxyAdapter)

	// The scheduled test: A is faster, so the group starts on A.
	for _, proxy := range []C.Proxy{f.proxyA, f.proxyB} {
		_, err := proxy.URLTest(context.Background(), f.testURL, nil)
		require.NoError(t, err)
	}
	f.a.tests.Store(0)
	f.b.tests.Store(0)
	require.Equal(t, "A", group.Now())
	return f
}

// request opens a connection to host through the group, writes to it, and
// says whether anything came back before the failure deadline had passed.
func (f *healthFixture) request(host string) (C.Conn, bool) {
	f.t.Helper()
	conn, err := f.dialer.DialContext(context.Background(), &C.Metadata{NetWork: C.TCP, Host: host, DstPort: 443})
	require.NoError(f.t, err)
	f.t.Cleanup(func() { _ = conn.Close() })
	_, err = conn.Write([]byte("hello " + host))
	require.NoError(f.t, err)
	got := make(chan bool, 1)
	go func() {
		buffer := make([]byte, 64)
		read, _ := conn.Read(buffer)
		got <- read > 0
	}()
	select {
	case ok := <-got:
		return conn, ok
	case <-time.After(3 * health().firstResponse):
		return conn, false
	}
}

func (f *healthFixture) now() string {
	return f.group.Now()
}

func TestAutoGroupsMoveNewConnectionsOffANodeThatHangs(t *testing.T) {
	for _, kind := range []string{"url-test", "fallback"} {
		for _, fromProvider := range []bool{false, true} {
			name := kind + "/proxies"
			if fromProvider {
				name = kind + "/mounted provider"
			}
			t.Run(name, func(t *testing.T) {
				f := newHealthFixture(t, kind, fromProvider)

				established, ok := f.request("one.example")
				require.False(t, ok)
				require.Equal(t, "A", f.now(), "one slow response must not switch")

				_, ok = f.request("two.example")
				require.False(t, ok)
				_, ok = f.request("three.example")
				require.False(t, ok)

				require.Equal(t, "B", f.now())
				_, ok = f.request("four.example")
				require.True(t, ok, "a new connection goes through B")
				require.Equal(t, "hello four.example", f.b.got("four.example"))
				require.Empty(t, f.a.got("four.example"))

				// The connection already on A is left open.
				_, err := established.Write([]byte(" again"))
				require.NoError(t, err)
				require.Eventually(t, func() bool {
					return f.a.got("one.example") == "hello one.example again"
				}, time.Second, 10*time.Millisecond)

				// Nothing has been tested yet; after the cooldown, a new
				// connection has A, and only A, tested once.
				require.Zero(t, f.a.tests.Load())
				require.Zero(t, f.b.tests.Load())
				time.Sleep(health().cooldown)
				_, ok = f.request("five.example")
				require.True(t, ok)
				require.Eventually(t, func() bool { return f.a.tests.Load() == 1 }, time.Second, 10*time.Millisecond)
				require.Eventually(t, func() bool { return !nodeHealth.isSuspect(f.proxyA) }, time.Second, 10*time.Millisecond)

				// A passed its test, but the group stays on B for the hold.
				_, ok = f.request("six.example")
				require.True(t, ok)
				require.Equal(t, "B", f.now())
				require.Equal(t, int32(1), f.a.tests.Load())
				require.Zero(t, f.b.tests.Load())
				if f.provider != nil {
					require.Zero(t, f.provider.checks.Load(), "no test of the whole provider")
				}
			})
		}
	}
}

func TestAutoGroupsKeepANodeThatFailsOnOneTarget(t *testing.T) {
	for _, kind := range []string{"url-test", "fallback"} {
		t.Run(kind, func(t *testing.T) {
			f := newHealthFixture(t, kind, true)
			for i := 0; i < 4; i++ {
				_, ok := f.request("down.example")
				require.False(t, ok)
			}
			require.Equal(t, "A", f.now())
			require.Zero(t, f.a.tests.Load()+f.b.tests.Load())
			require.Zero(t, f.provider.checks.Load())
		})
	}
}

func TestAutoGroupsForgetFailuresOnASuccess(t *testing.T) {
	f := newHealthFixture(t, "url-test", false)
	_, ok := f.request("one.example")
	require.False(t, ok)
	_, ok = f.request("two.example")
	require.False(t, ok)
	f.a.hang.Store(false)
	_, ok = f.request("three.example")
	require.True(t, ok)
	f.a.hang.Store(true)
	_, ok = f.request("four.example")
	require.False(t, ok)
	require.Equal(t, "A", f.now())
}

func TestAutoGroupsDoNotCountAConnectionClosedBeforeItsAnswer(t *testing.T) {
	f := newHealthFixture(t, "url-test", false)
	for _, host := range []string{"one.example", "two.example", "three.example"} {
		conn, err := f.dialer.DialContext(context.Background(), &C.Metadata{NetWork: C.TCP, Host: host, DstPort: 443})
		require.NoError(t, err)
		_, err = conn.Write([]byte("hello"))
		require.NoError(t, err)
		require.NoError(t, conn.Close())
	}
	time.Sleep(2 * health().firstResponse)
	require.Equal(t, "A", f.now())
}

func TestAutoGroupsCountDialFailuresPerNode(t *testing.T) {
	f := newHealthFixture(t, "fallback", false)
	require.NoError(t, f.a.listener.Close())
	for _, host := range []string{"one.example", "two.example", "three.example"} {
		_, err := f.dialer.DialContext(context.Background(), &C.Metadata{NetWork: C.TCP, Host: host, DstPort: 443})
		require.Error(t, err)
		time.Sleep(health().spread)
	}
	require.Equal(t, "B", f.now())
	require.Zero(t, f.b.tests.Load(), "B is not tested for A's failures")
}

// With every node hanging, as when the network is gone, the second node
// caught clears the first: nothing answered in between.
func TestAutoGroupsAvoidNoNodeWhenEveryNodeFails(t *testing.T) {
	f := newHealthFixture(t, "url-test", false)
	setHealth(t, func(s *healthSettings) { s.cooldown = time.Minute })
	f.b.hang.Store(true)
	for _, host := range []string{"one.example", "two.example", "three.example"} {
		_, ok := f.request(host)
		require.False(t, ok)
	}
	require.True(t, nodeHealth.isSuspect(f.proxyA))
	require.Equal(t, "B", f.now())
	for _, host := range []string{"four.example", "five.example", "six.example"} {
		_, ok := f.request(host)
		require.False(t, ok)
	}
	require.False(t, nodeHealth.isSuspect(f.proxyA))
	require.False(t, nodeHealth.isSuspect(f.proxyB))
	require.Nil(t, nodeHealth.suspects())
}

func TestAutoGroupsUseSuspectsWhenNothingElseIsAlive(t *testing.T) {
	fastHealthTimings(t)
	a, b := namedProxy("A"), namedProxy("B")
	var pick healthPick
	all := []C.Proxy{a, b}
	got, avoiding := pick.usable(all, map[C.Proxy]struct{}{a: {}, b: {}}, "http://test")
	require.Equal(t, all, got)
	require.False(t, avoiding)
	got, avoiding = pick.usable(all, map[C.Proxy]struct{}{a: {}}, "http://test")
	require.Equal(t, []C.Proxy{b}, got)
	require.True(t, avoiding)
}

// A suspect that passes its tests beats members that fail them.
func TestURLTestKeepsAnAliveSuspectOverDeadMembers(t *testing.T) {
	fastHealthTimings(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	testAddr := strings.TrimPrefix(server.URL, "http://")
	alive := newFakeNode(t, testAddr, 0).proxy("A")
	deadNode := newFakeNode(t, testAddr, 0)
	notice, dead := deadNode.proxy("剩余流量"), deadNode.proxy("B")
	require.NoError(t, deadNode.listener.Close())
	for _, proxy := range []C.Proxy{alive, notice, dead} {
		_, _ = proxy.URLTest(context.Background(), server.URL, nil)
	}
	group, err := NewURLTest(GroupCommonOption{Name: "auto", URL: server.URL}, URLTestOption{}, namedProxy("COMPATIBLE"),
		[]P.ProxyProvider{&fakeProvider{name: "p", proxies: []C.Proxy{notice, alive, dead}}})
	require.NoError(t, err)
	require.Equal(t, "A", group.Now())
	markSuspect(alive, time.Now().Add(time.Minute))
	require.Equal(t, "A", group.Now())
}

func TestResetHealthForgetsSuspects(t *testing.T) {
	f := newHealthFixture(t, "fallback", false)
	for _, host := range []string{"one.example", "two.example", "three.example"} {
		_, _ = f.request(host)
	}
	require.True(t, nodeHealth.isSuspect(f.proxyA))
	ResetHealth()
	require.False(t, nodeHealth.isSuspect(f.proxyA))
	_, ok := f.request("four.example")
	require.False(t, ok, "without a hold the group is back on A")
}

func TestManualChoicesIgnoreSuspects(t *testing.T) {
	f := newHealthFixture(t, "url-test", false)
	for _, host := range []string{"one.example", "two.example", "three.example"} {
		_, _ = f.request(host)
	}
	require.True(t, nodeHealth.isSuspect(f.proxyA))

	selector, err := NewSelector(
		GroupCommonOption{Name: "Manual"},
		SelectorOption{},
		namedProxy("COMPATIBLE"),
		[]P.ProxyProvider{&fakeProvider{name: "p", proxies: []C.Proxy{f.proxyA, f.proxyB}}},
	)
	require.NoError(t, err)
	require.NoError(t, selector.Set("A"))
	require.Equal(t, "A", selector.Now())

	require.NoError(t, f.group.(SelectAble).Set("A"))
	require.Equal(t, "A", f.now(), "a member fixed by hand stays")
}

func TestHealthThresholdFollowsMaxFailedTimes(t *testing.T) {
	require.Equal(t, 3, healthThresholdFor(0))
	require.Equal(t, 2, healthThresholdFor(1))
	require.Equal(t, 5, healthThresholdFor(5))

	fastHealthTimings(t)
	proxy := namedProxy("n")
	// A direct member is never tracked by a group, but the record works the same.
	require.False(t, healthTracked(proxy))
	for i := 0; i < 6; i++ {
		nodeHealth.failure(proxy, "burst"+strconv.Itoa(i), 5, "test")
	}
	require.False(t, nodeHealth.isSuspect(proxy), "a burst is one failure")
	for i := 1; i < 4; i++ {
		time.Sleep(health().spread)
		nodeHealth.failure(proxy, "t"+strconv.Itoa(i), 5, "test")
	}
	require.False(t, nodeHealth.isSuspect(proxy))
	time.Sleep(health().spread)
	nodeHealth.failure(proxy, "t4", 5, "test")
	require.True(t, nodeHealth.isSuspect(proxy))
}

func TestHealthRecordsExpire(t *testing.T) {
	fastHealthTimings(t)
	setHealth(t, func(s *healthSettings) { s.window = 50 * time.Millisecond })
	first, second := namedProxy("first"), namedProxy("second")
	nodeHealth.failure(first, "one", 3, "test")
	nodeHealth.failure(first, "two", 3, "test")
	time.Sleep(2 * health().window)
	nodeHealth.failure(first, "three", 3, "test")
	require.False(t, nodeHealth.isSuspect(first), "failures past the window do not count")
	time.Sleep(2 * health().window)
	nodeHealth.failure(second, "one", 3, "test")
	require.Equal(t, int32(1), nodeHealth.size.Load(), "the stale record is dropped")
}

// B1: an empty write, as the tunnel makes for a client that has said nothing
// yet, is not a request.
func TestAutoGroupsIgnoreAnEmptyWrite(t *testing.T) {
	f := newHealthFixture(t, "url-test", false)
	conn, err := f.dialer.DialContext(context.Background(), &C.Metadata{NetWork: C.TCP, Host: "idle.example", DstPort: 443})
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write(nil)
	require.NoError(t, err)
	time.Sleep(3 * health().firstResponse)
	require.False(t, hasRecord(f.proxyA))
}

// M1: a healthy node in front of dead targets: refused ones, which the node
// closes or reports at once, and, mixed with live ones, silent ones.
func TestAutoGroupsDoNotBlameANodeForDeadTargets(t *testing.T) {
	f := newHealthFixture(t, "url-test", false)
	f.a.hang.Store(false)
	for i := 0; i < 4; i++ {
		round := strconv.Itoa(i)
		_, ok := f.request("refuse." + round + ".example")
		require.False(t, ok)
		_, err := f.dialer.DialContext(context.Background(), &C.Metadata{NetWork: C.TCP, Host: "bad." + round + ".example", DstPort: 443})
		require.Error(t, err)
	}
	require.False(t, hasRecord(f.proxyA))
	for i := 0; i < 4; i++ {
		round := strconv.Itoa(i)
		_, ok := f.request("blackhole." + round + ".example")
		require.False(t, ok)
		_, ok = f.request("live" + round + ".example")
		require.True(t, ok)
	}
	require.Nil(t, nodeHealth.suspects())
	require.Equal(t, "A", f.now())
}

// M1: an app trying several dead addresses at once is one failure.
func TestAutoGroupsCountAParallelBurstOnce(t *testing.T) {
	f := newHealthFixture(t, "fallback", false)
	f.a.hang.Store(false)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		host := "blackhole." + strconv.Itoa(i) + ".example"
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = f.request(host)
		}()
	}
	wg.Wait()
	time.Sleep(health().firstResponse)
	require.Nil(t, nodeHealth.suspects())
	require.Equal(t, "A", f.now())
}

// M1: an HTTP node refusing a target it cannot reach is the target's failure.
func TestAutoGroupsDoNotCountTargetRefusalsByHTTPNodes(t *testing.T) {
	f := newHealthFixture(t, "fallback", false)
	for i := 0; i < 4; i++ {
		_, err := f.dialer.DialContext(context.Background(), &C.Metadata{NetWork: C.TCP, Host: "bad." + strconv.Itoa(i) + ".example", DstPort: 443})
		require.Error(t, err)
		time.Sleep(health().spread)
	}
	require.False(t, hasRecord(f.proxyA))
}

// M2: an answer after the deadline takes the failures back.
func TestAutoGroupsTakeBackAFailureAnsweredLate(t *testing.T) {
	f := newHealthFixture(t, "url-test", false)
	_, ok := f.request("one.example")
	require.False(t, ok)
	_, ok = f.request("two.example")
	require.False(t, ok)
	f.a.hang.Store(false)
	conn, err := f.dialer.DialContext(context.Background(), &C.Metadata{NetWork: C.TCP, Host: "slow.example", DstPort: 443})
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte("hello"))
	require.NoError(t, err)
	go func() { _, _ = io.ReadAll(conn) }()
	require.Eventually(t, func() bool { return !hasRecord(f.proxyA) }, time.Second, 10*time.Millisecond)
	f.a.hang.Store(true)
	_, ok = f.request("three.example")
	require.False(t, ok)
	require.Equal(t, "A", f.now())
}

// M4: errors that say the device is offline are not the node's.
func TestHealthLocalErrors(t *testing.T) {
	require.True(t, healthLocalError(fmt.Errorf("dial: %w", syscall.ENETUNREACH)))
	require.True(t, healthLocalError(fmt.Errorf("resolve: %w", &net.DNSError{Err: "no such host", Name: "node.example"})))
	require.True(t, healthLocalError(fmt.Errorf("x: %w", resolver.ErrIPNotFound)))
	require.False(t, healthLocalError(fmt.Errorf("dial: %w", syscall.ECONNREFUSED)))
	require.False(t, healthLocalError(context.DeadlineExceeded))
}

// M5: an auto group inside another moves off its bad node by itself; the
// outer group does not hold that against the inner group.
func TestNestedAutoGroupsBlameOnlyTheNode(t *testing.T) {
	f := newHealthFixture(t, "url-test", false)
	inner := adapter.NewProxy(f.dialer)
	outer, err := NewFallback(GroupCommonOption{Name: "Outer", URL: f.testURL}, FallbackOption{}, namedProxy("COMPATIBLE"),
		[]P.ProxyProvider{&fakeProvider{name: "p", proxies: []C.Proxy{inner, f.b.proxy("C")}}})
	require.NoError(t, err)
	require.Equal(t, "Auto", outer.Now())
	for _, host := range []string{"one.example", "two.example", "three.example"} {
		conn, err := outer.DialContext(context.Background(), &C.Metadata{NetWork: C.TCP, Host: host, DstPort: 443})
		require.NoError(t, err)
		defer conn.Close()
		_, err = conn.Write([]byte("hello"))
		require.NoError(t, err)
		time.Sleep(3 * health().firstResponse)
	}
	require.True(t, nodeHealth.isSuspect(f.proxyA))
	require.False(t, hasRecord(inner))
	require.Equal(t, "Auto", outer.Now())
	require.Equal(t, "B", f.now())
}

// M6: a suspect no group tests any more, as after a reload, is dropped.
func TestOrphanSuspectsAreDropped(t *testing.T) {
	fastHealthTimings(t)
	orphan := namedProxy("orphan")
	markSuspect(orphan, time.Now().Add(-2*health().cooldown))
	require.Empty(t, nodeHealth.claimProbes(func() []C.Proxy { return nil }))
	require.Nil(t, nodeHealth.suspects())
	require.False(t, hasRecord(orphan))
	require.Zero(t, nodeHealth.nextProbe.Load())
}

func BenchmarkHealthDialPathWithRecords(b *testing.B) {
	ResetHealth()
	defer ResetHealth()
	node := namedProxy("n")
	nodeHealth.failure(namedProxy("other"), "t", 3, "bench")
	group := &GroupBase{}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		group.probeSuspects("", "")
		_ = nodeHealth.suspects()
		nodeHealth.success(node)
	}
}
