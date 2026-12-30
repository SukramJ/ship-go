package mdns

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/enbility/go-avahi"
	"github.com/enbility/ship-go/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordingReport is a hub that knows one trusted SKI and records the reports.
type recordingReport struct {
	trustedSKI string
	block      chan struct{}

	mux    sync.Mutex
	calls  int
	active atomic.Int32
	most   int32
	last   map[string]*api.MdnsEntry
	new    bool
}

func (r *recordingReport) ReportMdnsEntries(entries map[string]*api.MdnsEntry, newEntries bool) {
	active := r.active.Add(1)
	defer r.active.Add(-1)
	r.mux.Lock()
	r.calls++
	r.most = max(r.most, active)
	r.last = entries
	r.new = r.new || newEntries
	r.mux.Unlock()
	if r.block != nil {
		<-r.block
	}
}

func (r *recordingReport) IsMdnsServiceTrusted(ski, _ string) bool { return ski == r.trustedSKI }

func newLimitManager(report api.MdnsReportInterface) *MdnsManager {
	return &MdnsManager{
		entries:        map[string]*api.MdnsEntry{},
		pairingEntries: map[string]*api.ShipPairingTXT{},
		report:         report,
	}
}

func announceShip(m *MdnsManager, name, ski string, addresses ...net.IP) {
	m.processShipMdnsEntry(map[string]string{
		"txtvers": "1", "id": name, "path": "/ship/", "ski": ski, "register": "false",
	}, name, "host.local", addresses, 4712, false)
}

func TestShipEntriesAreLimited(t *testing.T) {
	m := newLimitManager(nil)
	for i := range 1000 {
		announceShip(m, fmt.Sprintf("device-%d", i), fmt.Sprintf("ski-%d", i), net.IPv4(192, 0, 2, 1))
	}
	assert.LessOrEqual(t, len(m.copyMdnsEntries()), 128)
	_, first := m.mdnsEntry("device-0")
	assert.True(t, first, "devices that are already known stay")
}

func TestTrustedShipEntryIsKeptWhenTheListIsFull(t *testing.T) {
	m := newLimitManager(&recordingReport{trustedSKI: "trusted"})
	for i := range 1000 {
		announceShip(m, fmt.Sprintf("device-%d", i), fmt.Sprintf("ski-%d", i), net.IPv4(192, 0, 2, 1))
	}
	announceShip(m, "box", "trusted", net.IPv4(192, 0, 2, 2))
	for i := range 200 {
		announceShip(m, fmt.Sprintf("later-%d", i), fmt.Sprintf("later-%d", i), net.IPv4(192, 0, 2, 1))
	}
	_, ok := m.mdnsEntry("box")
	assert.True(t, ok)
	assert.LessOrEqual(t, len(m.copyMdnsEntries()), 128)
}

func TestAddressesOfAShipEntryAreLimited(t *testing.T) {
	m := newLimitManager(nil)
	for i := range 200 {
		announceShip(m, "device", "ski", net.IPv4(192, 0, 2, byte(i)))
	}
	entry, ok := m.mdnsEntry("device")
	require.True(t, ok)
	assert.LessOrEqual(t, len(entry.Addresses), 16)
	assert.Equal(t, "192.0.2.199", entry.Addresses[len(entry.Addresses)-1].String(), "the newest address stays")
}

// Changes that arrive while a report is being handled are reported together with the latest
// state, and so are requests.
func TestReportsAreCombined(t *testing.T) {
	report := &recordingReport{block: make(chan struct{})}
	m := newLimitManager(report)
	for i := range 50 {
		announceShip(m, fmt.Sprintf("device-%d", i), fmt.Sprintf("ski-%d", i), net.IPv4(192, 0, 2, 1))
	}
	m.RequestMdnsEntries()
	time.Sleep(100 * time.Millisecond)
	assert.EqualValues(t, 1, report.active.Load(), "one report at a time")
	close(report.block)

	require.Eventually(t, func() bool {
		report.mux.Lock()
		defer report.mux.Unlock()
		return len(report.last) == 50 && report.active.Load() == 0
	}, 2*time.Second, time.Millisecond, "the last report has every entry")
	report.mux.Lock()
	defer report.mux.Unlock()
	assert.LessOrEqual(t, report.calls, 3)
	assert.True(t, report.new)
}

func TestPairingEntriesAreLimited(t *testing.T) {
	m := newLimitManager(nil)
	delivered := 0
	m.RegisterPairingCallback(func(*api.ShipPairingTXT) bool { delivered++; return true })
	for i := range 1000 {
		m.processShipPairingMdnsEntry(map[string]string{
			"txtvers": "1", "partype": "fpSha256", "forid": "local", "forpar": fmt.Sprintf("%064X", 1),
			"trustid": fmt.Sprintf("box-%d", i), "trustpar": fmt.Sprintf("%064X", i), "trustcurve": "secp256r1",
			"type": "addCu", "trustnonce": fmt.Sprintf("%032X", i), "alg": "hmacSha256", "digest": fmt.Sprintf("%064X", i),
		}, fmt.Sprintf("request-%d", i), false)
	}
	assert.Equal(t, 1000, delivered, "every request is still evaluated")
	assert.LessOrEqual(t, len(m.pairingEntries), 128)
}

func TestAvahiForgetsTheElementsOfARemovedService(t *testing.T) {
	a := NewAvahiProvider([]int32{avahi.InterfaceUnspec})
	var removed map[string]string
	cb := func(elements map[string]string, _, _, _ string, _ []net.IP, _ int, remove bool) {
		if remove {
			removed = elements
		}
	}
	service := avahi.Service{
		Name: "device", Type: shipZeroConfServiceType, Domain: "local", Address: "192.0.2.1",
		Txt: [][]byte{[]byte("txtvers=1"), []byte("ski=abc")},
	}
	require.NoError(t, a.processAddedService(service, cb))
	require.Len(t, a.serviceElements, 1)

	require.NoError(t, a.processRemovedService(service, cb))

	assert.Equal(t, "abc", removed["ski"], "the removal still carries the elements")
	assert.Empty(t, a.serviceElements)
}
