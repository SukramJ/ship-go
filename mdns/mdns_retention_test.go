package mdns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/enbility/ship-go/api"
	"github.com/enbility/zeroconf/v3"
	zeroconfapi "github.com/enbility/zeroconf/v3/api"
	"github.com/enbility/zeroconf/v3/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func skisOf(entries map[string]*api.MdnsEntry) []string {
	var skis []string
	for _, entry := range entries {
		skis = append(skis, entry.Ski)
	}
	return skis
}

func (m *MdnsManager) removeShip(name string, elements map[string]string) {
	m.processShipMdnsEntry(elements, name, "host.local", nil, 4712, true)
}

func fillShipEntries(m *MdnsManager, n int, ski func(i int) string) {
	for i := range n {
		announceShip(m, fmt.Sprintf("device-%d", i), ski(i), net.IPv4(192, 0, 2, 1))
	}
}

func otherSKI(i int) string { return fmt.Sprintf("ski-%d", i) }

// The name of a service is not unique. Each SKI announced under it has its own entry.
func TestServicesWithTheSameNameAreKeptApart(t *testing.T) {
	m := newLimitManager(nil)
	announceShip(m, "box", "foreign", net.IPv4(192, 0, 2, 1))
	announceShip(m, "box", "trusted", net.IPv4(192, 0, 2, 2))
	announceShip(m, "box", "TRUSTED", net.IPv4(192, 0, 2, 3))

	entries := m.copyMdnsEntries()
	assert.Len(t, entries, 2)
	for _, entry := range entries {
		assert.Equal(t, "box", entry.Name)
		if entry.Ski == "foreign" {
			assert.Len(t, entry.Addresses, 1)
		} else {
			assert.Len(t, entry.Addresses, 2)
		}
	}

	m.removeShip("box", nil)
	assert.Empty(t, m.copyMdnsEntries(), "a removal has only the name")
}

func TestShipEntryIsRemovedByItsName(t *testing.T) {
	for name, elements := range map[string]map[string]string{
		"no text":         nil,
		"another version": {"txtvers": "2", "id": "x", "path": "/", "ski": "ski", "register": "false"},
		"own ski":         {"txtvers": "1", "id": "x", "path": "/", "ski": "own", "register": "false"},
		"bad register":    {"txtvers": "1", "id": "x", "path": "/", "ski": "ski", "register": "?"},
	} {
		t.Run(name, func(t *testing.T) {
			m := newLimitManager(nil)
			m.ski = "own"
			announceShip(m, "box", "ski", net.IPv4(192, 0, 2, 1))
			m.removeShip("box", elements)
			assert.Empty(t, m.copyMdnsEntries())
		})
	}
}

// fakeBrowser hands the channels of the browser to the test.
type fakeBrowser struct {
	entries, removed chan<- *zeroconf.ServiceEntry
	ready            chan struct{}
}

func (*fakeBrowser) Register(string, string, string, int, []string, []net.Interface) (ZeroconfServerInterface, error) {
	return nil, errors.New("not used")
}

func (b *fakeBrowser) Browse(ctx context.Context, _, _ string, entries, removed chan<- *zeroconf.ServiceEntry, _ ...zeroconf.ClientOption) error {
	b.entries, b.removed = entries, removed
	close(b.ready)
	<-ctx.Done()
	return nil
}

// Zeroconf reports the last record of a service with its removal, which may lack the text.
func TestZeroconfPassesRemovalsWithoutText(t *testing.T) {
	browser := &fakeBrowser{ready: make(chan struct{})}
	z := NewZeroconfProvider(nil)
	z.serverFactory = browser
	m := newLimitManager(nil)
	z.Start(api.PairingModeOff, false, m.processMdnsEntry)
	defer z.Shutdown()
	<-browser.ready

	for name, text := range map[string][]string{"none": nil, "duplicate keys": {"ski=1", "ski=2"}} {
		announceShip(m, "box", "ski", net.IPv4(192, 0, 2, 1))
		service := &zeroconf.ServiceEntry{Text: text}
		service.Instance, service.Service = "box", shipZeroConfServiceType
		browser.removed <- service
		assert.Eventually(t, func() bool { return len(m.copyMdnsEntries()) == 0 }, time.Second, time.Millisecond, name)
	}
}

// A service that found the list full is not announced again, so it is remembered.
func TestServiceBeyondTheLimitFollowsWhenAPlaceIsFree(t *testing.T) {
	report := &recordingReport{}
	m := newLimitManager(report)
	fillShipEntries(m, maxMdnsEntries, otherSKI)
	announceShip(m, "box", "waiting", net.IPv4(192, 0, 2, 2))
	announceShip(m, "box", "waiting", net.IPv4(192, 0, 2, 3))
	assert.NotContains(t, skisOf(m.copyMdnsEntries()), "waiting")

	m.removeShip("device-5", nil)

	entry, ok := m.mdnsEntry("box")
	require.True(t, ok)
	assert.Len(t, entry.Addresses, 2, "every address that was announced")
	assert.Len(t, m.copyMdnsEntries(), maxMdnsEntries)
}

func TestServiceBeyondTheLimitFollowsWhenItIsTrusted(t *testing.T) {
	report := &recordingReport{}
	m := newLimitManager(report)
	fillShipEntries(m, maxMdnsEntries, otherSKI)
	announceShip(m, "box", "box-ski", net.IPv4(192, 0, 2, 2))

	report.trustedSKI = "box-ski"
	m.RequestMdnsEntries() // RegisterRemoteService does this

	assert.Eventually(t, func() bool {
		report.mux.Lock()
		defer report.mux.Unlock()
		for _, entry := range report.last {
			if entry.Ski == "box-ski" {
				return true
			}
		}
		return false
	}, time.Second, time.Millisecond)
	assert.Len(t, m.copyMdnsEntries(), maxMdnsEntries)
}

func TestServiceBeyondTheLimitIsForgottenWithItsRemoval(t *testing.T) {
	m := newLimitManager(nil)
	fillShipEntries(m, maxMdnsEntries, otherSKI)
	announceShip(m, "box", "waiting", net.IPv4(192, 0, 2, 2))
	m.removeShip("box", nil)
	m.removeShip("device-5", nil)
	assert.Len(t, m.copyMdnsEntries(), maxMdnsEntries-1)
}

// trustingReport trusts several SKIs.
type trustingReport struct {
	recordingReport
	trusted map[string]bool
}

func (r *trustingReport) IsMdnsServiceTrusted(ski, _ string) bool { return r.trusted[ski] }

// Anyone can announce a trusted SKI. Such entries only take places from each other, and each one
// gets its turn.
func TestEntriesThatClaimOneIdentity(t *testing.T) {
	report := &trustingReport{trusted: map[string]bool{"box": true, "wallbox": true}}
	m := newLimitManager(report)
	announceShip(m, "wallbox", "wallbox", net.IPv4(192, 0, 2, 3))
	fillShipEntries(m, 2*maxMdnsEntries, func(int) string { return "box" })
	_, ok := m.mdnsEntry("wallbox")
	assert.True(t, ok, "another trusted service keeps its place")

	announceShip(m, "real", "box", net.IPv4(192, 0, 2, 2))
	_, ok = m.mdnsEntry("real")
	assert.True(t, ok, "the last one gets a place")

	seen := map[string]bool{}
	for range 4 {
		for _, entry := range m.copyMdnsEntries() {
			seen[entry.Name] = true
		}
		m.RequestMdnsEntries()
		require.Eventually(t, func() bool {
			m.muxReport.Lock()
			defer m.muxReport.Unlock()
			return !m.reportRunning
		}, 2*time.Second, time.Millisecond)
	}
	assert.Greater(t, len(seen), 2*maxMdnsEntries-2, "all that are remembered get a turn")
	assert.LessOrEqual(t, len(m.copyMdnsEntries()), maxMdnsEntries)
}

func pairingElements(forID string, i int) map[string]string {
	return map[string]string{
		"txtvers": "1", "partype": "fpSha256", "forid": forID, "forpar": fmt.Sprintf("%064X", 1),
		"trustid": fmt.Sprintf("box-%d", i), "trustpar": fmt.Sprintf("%064X", i), "trustcurve": "secp256r1",
		"type": "addCu", "trustnonce": fmt.Sprintf("%032X", i), "alg": "hmacSha256", "digest": fmt.Sprintf("%064X", i),
	}
}

// Requests that arrive while no listener is active are evaluated when it starts. The latest ones
// for this device are kept.
func TestLatestPairingRequestsAreKept(t *testing.T) {
	m := newLimitManager(nil)
	m.identifier = "local"
	for i := range 2 * maxMdnsEntries {
		m.processShipPairingMdnsEntry(pairingElements("local", i), fmt.Sprintf("early-%d", i), false)
	}
	m.processShipPairingMdnsEntry(pairingElements("local", 1000), "request", false)
	_, ok := m.pairingMdnsEntry("request")
	assert.True(t, ok, "the latest request is kept")

	for i := range 2 * maxMdnsEntries {
		m.processShipPairingMdnsEntry(pairingElements("other", i), fmt.Sprintf("later-%d", i), false)
	}
	_, ok = m.pairingMdnsEntry("request")
	assert.True(t, ok, "requests for other devices do not replace it")
	assert.LessOrEqual(t, len(m.pairingEntries), maxMdnsEntries)
}

// RFC 6762 section 17: a packet, including IP and UDP headers, must not exceed 9000 bytes.
func TestZeroconfIgnoresPacketsThatAreTooLarge(t *testing.T) {
	sizes := []int{65000, 8973, 8972, 100}
	var mux sync.Mutex
	conn := mocks.NewMockPacketConn(t)
	conn.EXPECT().ReadFrom(mock.Anything).RunAndReturn(func([]byte) (int, int, net.Addr, error) {
		mux.Lock()
		defer mux.Unlock()
		if len(sizes) == 0 {
			return 0, 0, nil, net.ErrClosed
		}
		n := sizes[0]
		sizes = sizes[1:]
		return n, 1, &net.UDPAddr{}, nil
	})
	var wrapped zeroconfapi.PacketConn = zeroconfPacketConn{conn}

	buffer := make([]byte, 65536)
	for _, want := range []int{8972, 100} {
		n, _, _, err := wrapped.ReadFrom(buffer)
		require.NoError(t, err)
		assert.Equal(t, want, n)
	}
	_, _, _, err := wrapped.ReadFrom(buffer)
	assert.ErrorIs(t, err, net.ErrClosed)
}
