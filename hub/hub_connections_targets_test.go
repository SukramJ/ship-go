package hub

import (
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/enbility/ship-go/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// silentListener accepts connections and never answers. It counts them.
func silentListener(t *testing.T) (int, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	count := &atomic.Int32{}
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop); _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			count.Add(1)
			go func() { <-stop; _ = conn.Close() }()
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port, count
}

func setAttemptTimeLimit(t *testing.T, limit time.Duration) {
	t.Helper()
	previous := connectionAttemptTimeLimit
	connectionAttemptTimeLimit = limit
	t.Cleanup(func() { connectionAttemptTimeLimit = previous })
}

// Another service that announces the SKI of a trusted one does not keep it from being reached.
func TestAttemptTriesEveryServiceWithTheSKI(t *testing.T) {
	dut, box := newDUT(t, newDeviceCertificate(t, "dut")), newDUT(t, newDeviceCertificate(t, "box"))
	dut.trust(t, box.ski)
	box.trust(t, dut.ski)
	silent, _ := silentListener(t)
	loopback := net.ParseIP("127.0.0.1")

	dut.ReportMdnsEntries(map[string]*api.MdnsEntry{
		"a": {Name: "a", Ski: box.ski, Port: silent, Path: "/ship/", Addresses: []net.IP{loopback, loopback, loopback}},
		"b": {Name: "b", Ski: strings.ToUpper(box.ski), Port: box.port, Path: "/ship/", Addresses: []net.IP{loopback}},
	}, true)

	// up to 3 s of delay, one time-out of 5 s
	assert.Eventually(t, func() bool { return dut.isSkiConnected(box.ski) }, 12*time.Second, 10*time.Millisecond)
}

// The spelling of a SKI does not matter: there is one attempt.
func TestOneAttemptForEverySpellingOfASKI(t *testing.T) {
	h, entry := newAttemptHub(t)
	entries := map[string]*api.MdnsEntry{}
	for i, ski := range []string{attemptSki, strings.ToUpper(attemptSki), "AAAA-" + attemptSki[4:]} {
		cp := *entry
		cp.Name, cp.Ski = fmt.Sprintf("box-%d", i), ski
		entries[cp.Name] = &cp
	}

	h.ReportMdnsEntries(entries, true)

	assertAttemptScheduled(t, h)
	h.muxTimers.RLock()
	defer h.muxTimers.RUnlock()
	assert.Len(t, h.connectionDelayTimers, 1)
}

// An attempt has a time limit. The next one goes on with the targets that were not tried.
func TestNextAttemptGoesOnWithTheRemainingTargets(t *testing.T) {
	setAttemptTimeLimit(t, 100*time.Millisecond)
	dut, box := newDUT(t, newDeviceCertificate(t, "dut")), newDUT(t, newDeviceCertificate(t, "box"))
	service := dut.trust(t, box.ski)
	box.trust(t, dut.ski)
	silent, dials := silentListener(t)
	first := &api.MdnsEntry{Name: "a", Ski: box.ski, Host: "127.0.0.1", Port: silent, Path: "/ship/"}
	second := &api.MdnsEntry{Name: "b", Ski: box.ski, Host: "127.0.0.1", Port: box.port, Path: "/ship/"}

	start := time.Now()
	assert.False(t, dut.initateConnection(service, first, second))
	assert.Less(t, time.Since(start), 8*time.Second)
	assert.EqualValues(t, 1, dials.Load(), "a target that does not answer is not dialled again without the path")

	assert.True(t, dut.initateConnection(service, first, second))
	assert.EqualValues(t, 1, dials.Load())
}

func TestConnectionTargetsTakeTurns(t *testing.T) {
	v4, v6 := net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")
	targets := (&Hub{}).connectionTargets([]*api.MdnsEntry{
		{Name: "a", Host: "a.local", Port: 1, Addresses: []net.IP{v6, v4, v4}},
		{Name: "b", Port: 2, Addresses: []net.IP{v4}},
	})

	var order []string
	for _, target := range targets {
		order = append(order, net.JoinHostPort(target.host, target.port))
	}
	assert.Equal(t, []string{"a.local:1", "192.0.2.1:2", "192.0.2.1:1", "[2001:db8::1]:1"}, order)
}
