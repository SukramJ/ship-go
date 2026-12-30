package hub

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/enbility/ship-go/api"
	"github.com/enbility/ship-go/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

const attemptSki = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// newAttemptHub returns a hub with one trusted service. Its mDNS reports the known entries before
// RequestMdnsEntries returns, so a report always arrives as early as it can.
func newAttemptHub(t *testing.T) (*Hub, *api.MdnsEntry) {
	t.Helper()
	h := setupTestHubForTimer(t)
	service, err := api.NewServiceDetails(attemptSki, "", "")
	assert.NoError(t, err)
	service.SetTrusted(true)
	assert.True(t, h.addService(service))

	entry := &api.MdnsEntry{Name: "box", Ski: attemptSki, Host: "127.0.0.1", Port: freePort(t), Path: "/ship/"}

	reader := mocks.NewHubReaderInterface(t)
	reader.EXPECT().VisibleRemoteMdnsServicesUpdated(mock.Anything).Maybe()
	h.hubReader = reader
	mdns := mocks.NewMdnsInterface(t)
	mdns.EXPECT().AnnounceMdnsEntry().Return(nil).Maybe()
	mdns.EXPECT().RequestMdnsEntries().Run(func() {
		cp := *entry
		h.ReportMdnsEntries(map[string]*api.MdnsEntry{cp.Name: &cp}, false)
	}).Maybe()
	h.mdns = mdns
	t.Cleanup(func() { h.cancelConnectionDelayTimer(attemptSki) })
	return h, entry
}

// beginAttempt is what coordinateConnectionInitations does before the delay.
func beginAttempt(h *Hub) int {
	h.setConnectionAttemptRunning(attemptSki, true)
	return h.increaseConnectionAttemptCounter(attemptSki)
}

func assertAttemptScheduled(t *testing.T, h *Hub) {
	t.Helper()
	h.muxTimers.RLock()
	timer := h.connectionDelayTimers[attemptSki]
	h.muxTimers.RUnlock()
	assert.NotNil(t, timer, "the next attempt must be scheduled")
	assert.True(t, h.isConnectionAttemptRunning(attemptSki))
}

func TestFailedAttemptIsFollowedByAnother(t *testing.T) {
	h, entry := newAttemptHub(t)
	h.prepareConnectionInitation(attemptSki, beginAttempt(h), entry) // nothing listens there
	assertAttemptScheduled(t, h)
	counter, _ := h.getCurrentConnectionAttemptCounter(attemptSki)
	assert.Equal(t, 1, counter, "exactly one further attempt")
}

// RegisterRemoteService drops the counter. A report it requests is ignored while the attempt that
// this makes obsolete has not ended.
func TestObsoleteAttemptIsFollowedByAnother(t *testing.T) {
	h, entry := newAttemptHub(t)
	counter := beginAttempt(h)
	h.removeConnectionAttemptCounter(attemptSki)
	h.prepareConnectionInitation(attemptSki, counter, entry)
	assertAttemptScheduled(t, h)
}

// The connection can end before the attempt that established it has.
func TestAttemptWithoutConnectionIsFollowedByAnother(t *testing.T) {
	h, entry := newAttemptHub(t)
	counter := beginAttempt(h)
	h.connectionsInitiating[attemptSki] = newDialState() // the attempt ends without an error
	h.prepareConnectionInitation(attemptSki, counter, entry)
	assertAttemptScheduled(t, h)
}

func TestNoAttemptFollowsAConnection(t *testing.T) {
	h, entry := newAttemptHub(t)
	counter := beginAttempt(h)
	h.connections[attemptSki] = mocks.NewShipConnectionInterface(t)
	h.prepareConnectionInitation(attemptSki, counter, entry)
	assert.False(t, h.isConnectionAttemptRunning(attemptSki))
	assert.Empty(t, h.connectionDelayTimers)
}

func TestReportsAtTheSameTimeStartOneAttempt(t *testing.T) {
	for range 300 {
		h, entry := newAttemptHub(t)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				cp := *entry
				<-start
				h.coordinateConnectionInitations(attemptSki, &cp)
			})
		}
		close(start)
		wg.Wait()

		counter, _ := h.getCurrentConnectionAttemptCounter(attemptSki)
		h.cancelConnectionDelayTimer(attemptSki)
		if !assert.Equal(t, 0, counter, "only one attempt may start") {
			return
		}
	}
}

// At most one dial per SKI is open at any time, however many reports arrive while attempts fail.
func TestAttemptsDoNotOverlap(t *testing.T) {
	h, entry := newAttemptHub(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	assert.NoError(t, err)
	defer listener.Close()
	entry.Port = listener.Addr().(*net.TCPAddr).Port

	var mux sync.Mutex
	open, most, dials := 0, 0, 0
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mux.Lock()
			open++
			dials++
			most = max(most, open)
			mux.Unlock()
			go func() {
				time.Sleep(5 * time.Millisecond)
				mux.Lock()
				open--
				mux.Unlock()
				_ = conn.Close() // fails the TLS handshake
			}()
		}
	}()

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				h.mdns.RequestMdnsEntries()
				// run what is scheduled at once instead of after its delay
				h.muxTimers.RLock()
				if timer := h.connectionDelayTimers[attemptSki]; timer != nil && timer.timer.Stop() {
					timer.timer.Reset(0)
				}
				h.muxTimers.RUnlock()
				time.Sleep(time.Millisecond)
			}
		})
	}
	time.Sleep(time.Second)
	close(stop)
	wg.Wait()
	h.ServiceForIdentifier(attemptSki, "").SetTrusted(false) // no further attempt

	mux.Lock()
	defer mux.Unlock()
	assert.Greater(t, dials, 4)
	assert.Equal(t, 1, most)
}
