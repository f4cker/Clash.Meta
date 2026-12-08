package outboundgroup

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/require"
)

// fakeNode is an HTTP CONNECT proxy. It passes the test URL through, after
// testDelay; any other target is echoed, or, when hang is set, accepted and
// read but never answered.
type fakeNode struct {
	t         *testing.T
	listener  net.Listener
	testAddr  string
	testDelay time.Duration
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
	_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
	hang := n.hang.Load()
	buffer := make([]byte, 1024)
	for {
		read, err := reader.Read(buffer)
		if read > 0 {
			n.mu.Lock()
			n.received[target] += string(buffer[:read])
			n.mu.Unlock()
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
	saved := []time.Duration{healthFirstResponse, healthCooldown, healthHold}
	healthFirstResponse = 150 * time.Millisecond
	healthCooldown = 400 * time.Millisecond
	healthHold = 1500 * time.Millisecond
	ResetHealth()
	t.Cleanup(func() {
		healthFirstResponse, healthCooldown, healthHold = saved[0], saved[1], saved[2]
		ResetHealth()
	})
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
	case <-time.After(3 * healthFirstResponse):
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
				time.Sleep(healthCooldown)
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
	time.Sleep(2 * healthFirstResponse)
	require.Equal(t, "A", f.now())
}

func TestAutoGroupsCountDialFailuresPerNode(t *testing.T) {
	f := newHealthFixture(t, "fallback", false)
	require.NoError(t, f.a.listener.Close())
	for _, host := range []string{"one.example", "two.example", "three.example"} {
		_, err := f.dialer.DialContext(context.Background(), &C.Metadata{NetWork: C.TCP, Host: host, DstPort: 443})
		require.Error(t, err)
	}
	require.Equal(t, "B", f.now())
	require.Zero(t, f.b.tests.Load(), "B is not tested for A's failures")
}

func TestAutoGroupsUseSuspectsWhenNothingElseIsLeft(t *testing.T) {
	f := newHealthFixture(t, "url-test", false)
	healthCooldown = time.Minute
	f.b.hang.Store(true)
	for _, host := range []string{"one.example", "two.example", "three.example"} {
		_, ok := f.request(host)
		require.False(t, ok)
	}
	require.Equal(t, "B", f.now())
	for _, host := range []string{"four.example", "five.example", "six.example"} {
		_, ok := f.request(host)
		require.False(t, ok)
	}
	require.True(t, nodeHealth.isSuspect(f.proxyA))
	require.True(t, nodeHealth.isSuspect(f.proxyB))
	require.Equal(t, "A", f.now())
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
	for i := 0; i < 4; i++ {
		nodeHealth.failure(proxy, "t"+strconv.Itoa(i), 5, "test")
	}
	require.False(t, nodeHealth.isSuspect(proxy))
	nodeHealth.failure(proxy, "t4", 5, "test")
	require.True(t, nodeHealth.isSuspect(proxy))
}

func TestHealthRecordsExpire(t *testing.T) {
	fastHealthTimings(t)
	saved := healthWindow
	healthWindow = 50 * time.Millisecond
	t.Cleanup(func() { healthWindow = saved })
	first, second := namedProxy("first"), namedProxy("second")
	nodeHealth.failure(first, "one", 3, "test")
	nodeHealth.failure(first, "two", 3, "test")
	time.Sleep(2 * healthWindow)
	nodeHealth.failure(first, "three", 3, "test")
	require.False(t, nodeHealth.isSuspect(first), "failures past the window do not count")
	time.Sleep(2 * healthWindow)
	nodeHealth.failure(second, "one", 3, "test")
	require.Equal(t, int32(1), nodeHealth.size.Load(), "the stale record is dropped")
}
