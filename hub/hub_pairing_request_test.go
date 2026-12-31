package hub

import (
	"context"
	"encoding/hex"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/enbility/ship-go/api"
	"github.com/enbility/ship-go/mocks"
	"github.com/enbility/ship-go/pairing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// pairingReader records what the application hears about the Pairing Service.
type pairingReader struct {
	*stubHubReader
	mux                      sync.Mutex
	trusted, removed, failed []string
	reasons                  []error
}

func (r *pairingReader) ServiceAutoTrusted(i api.ServiceIdentity) {
	r.mux.Lock()
	defer r.mux.Unlock()
	r.trusted = append(r.trusted, i.ShipID)
}

func (r *pairingReader) ServiceAutoTrustFailed(i api.ServiceIdentity, reason error) {
	r.mux.Lock()
	defer r.mux.Unlock()
	r.failed = append(r.failed, i.ShipID)
	r.reasons = append(r.reasons, reason)
}

func (r *pairingReader) ServiceAutoTrustRemoved(i api.ServiceIdentity, _ string) {
	r.mux.Lock()
	defer r.mux.Unlock()
	r.removed = append(r.removed, i.ShipID)
}

func (r *pairingReader) lists() (trusted, removed, failed []string) {
	r.mux.Lock()
	defer r.mux.Unlock()
	return append([]string{}, r.trusted...), append([]string{}, r.removed...), append([]string{}, r.failed...)
}

// pairingFixture is a hub with a real listener and history. The mDNS records are kept here.
type pairingFixture struct {
	*Hub
	reader   *pairingReader
	history  *pairing.RingBufferHistoryProvider
	secret   api.PairingSecret
	mux      sync.Mutex
	callback func(*api.ShipPairingTXT) bool
	records  map[string]*api.ShipPairingTXT
}

const (
	pairingOwnID  = "hub-ship-id"
	pairingWindow = 300 * time.Millisecond
)

func fingerprintOf(digit string) string { return strings.Repeat(digit, 64) }

func newPairingFixture(t *testing.T) *pairingFixture {
	t.Helper()
	f := &pairingFixture{
		Hub: setupTestHubForTimer(t), reader: &pairingReader{stubHubReader: newStubHubReader()},
		secret: api.PairingSecret("0123456789abcdef"), records: map[string]*api.ShipPairingTXT{},
	}
	f.hubReader = f.reader
	f.addCuReplacementTracker = NewAddCuReplacementTrackerWithTimeout(pairingWindow)
	f.pairingConfig = &api.PairingConfig{Mode: api.PairingModeListener, Secret: f.secret}

	local, err := api.NewServiceDetails(shipIDSkiA, fingerprintOf("C"), pairingOwnID)
	require.NoError(t, err)
	f.history, err = pairing.NewRingBufferHistoryProvider(10, NewTestRingBufferPersistence())
	require.NoError(t, err)

	mdns := mocks.NewMdnsPairingInterface(t)
	mdns.EXPECT().SearchPairingServices(mock.Anything).RunAndReturn(func(callback func(*api.ShipPairingTXT) bool) error {
		f.mux.Lock()
		defer f.mux.Unlock()
		f.callback = callback
		return nil
	}).Maybe()
	mdns.EXPECT().RequestPairingEntries().RunAndReturn(func() (map[string]*api.ShipPairingTXT, error) {
		f.mux.Lock()
		defer f.mux.Unlock()
		records := map[string]*api.ShipPairingTXT{}
		for name, record := range f.records {
			records[name] = record
		}
		return records, nil
	}).Maybe()

	f.activePairingListener = pairing.NewPairingListener(mdns, pairing.NewHMACCalculator(), f.history, f.Hub, local)
	f.pairingService = mocks.NewShipPairingServiceInterface(t)
	require.NoError(t, f.activePairingListener.StartListening(context.Background(), f.secret))
	t.Cleanup(func() {
		f.addCuReplacementTracker.StopAll()
		_ = f.activePairingListener.StopListening()
	})
	return f
}

// request announces a valid request of a device.
func (f *pairingFixture) request(t *testing.T, shipID, fingerprint, nonce string) *api.ShipPairingTXT {
	t.Helper()
	record := &api.ShipPairingTXT{
		TxtVers: "1", ParType: api.ParTypeFPSHA256, ForId: pairingOwnID, ForPar: fingerprintOf("C"),
		TrustId: shipID, TrustPar: fingerprint, TrustCurve: api.CurveSecp256r1, Type: api.CommandTypeAddCU,
		TrustNonce: strings.Repeat(nonce, 32), Alg: api.AlgorithmHMACSHA256,
	}
	raw, err := hex.DecodeString(record.TrustNonce)
	require.NoError(t, err)
	digest, err := pairing.NewHMACCalculator().CalculateDigest(f.secret, api.HMACParams{
		Algorithm: record.Alg, Nonce: raw, TxtRecord: record,
	})
	require.NoError(t, err)
	record.Digest = strings.ToUpper(hex.EncodeToString(digest))

	f.mux.Lock()
	f.records[shipID] = record
	callback := f.callback
	f.mux.Unlock()
	callback(record)
	return record
}

func (f *pairingFixture) listening() bool { return f.activePairingListener.GetListenerStatus().Active }

func (f *pairingFixture) trustAddCu(shipID, fingerprint string) *api.ServiceDetails {
	service, _ := api.NewServiceDetails("", fingerprint, shipID)
	service.SetTrusted(true)
	service.SetPairingType(api.PairingTypeAddCu)
	f.addService(service)
	return service
}

// A valid request can contradict another trusted service. It is refused then, and nothing else
// changes: the previous device keeps its trust, and the listener goes on.
func TestPairingRequest_ConflictChangesNothing(t *testing.T) {
	f := newPairingFixture(t)
	old := f.trustAddCu("OLD", fingerprintOf("0"))
	f.RegisterRemoteService(api.ServiceIdentity{SKI: shipIDSkiB, ShipID: "NEW", Fingerprint: fingerprintOf("1")})

	record := f.request(t, "NEW", fingerprintOf("2"), "A")

	assert.True(t, old.Trusted())
	assert.Same(t, old, f.GetTrustedAddCuDevice())
	assert.True(t, f.listening())
	assert.False(t, f.history.HasSeenDigest(record.Alg, record.Digest))
	trusted, removed, failed := f.reader.lists()
	assert.Empty(t, trusted)
	assert.Empty(t, removed)
	assert.Equal(t, []string{"NEW"}, failed, "the application is informed")

	// the user removes the other entry, the device asks again
	f.UnregisterRemoteService(api.SKIToServiceIdentity(shipIDSkiB))
	f.request(t, "NEW", fingerprintOf("2"), "A")
	trusted, removed, _ = f.reader.lists()
	assert.Equal(t, []string{"NEW"}, trusted)
	assert.Equal(t, []string{"OLD"}, removed)
	assert.False(t, f.listening())
}

// A request that arrives in the replacement window is accepted when the window ends.
func TestPairingRequest_DeferredInTheReplacementWindow(t *testing.T) {
	f := newPairingFixture(t)
	f.trustAddCu("OLD", fingerprintOf("0"))
	f.addCuReplacementTracker.StartTimer("OLD", f.handleAddCuReplacementTimeout)

	f.request(t, "NEW", fingerprintOf("2"), "A")
	assert.Equal(t, "OLD", f.GetTrustedAddCuDevice().ShipID(), "not before the window ends")

	require.Eventually(t, func() bool { return f.GetTrustedAddCuDevice().ShipID() == "NEW" }, 3*time.Second, 5*time.Millisecond)
	_, _, failed := f.reader.lists()
	assert.Empty(t, failed)
}

// The window starts when the trusted device disconnects. No request is evaluated in it.
func TestPairingListenerStopsWhenTheReplacementWindowStarts(t *testing.T) {
	f := newPairingFixture(t)
	f.trustAddCu("OLD", fingerprintOf("0")).SetSKI(shipIDSkiB)
	connection := mocks.NewShipConnectionInterface(t)
	connection.EXPECT().RemoteSKI().Return(shipIDSkiB)

	f.HandleConnectionClosed(connection, false)

	assert.True(t, f.addCuReplacementTracker.IsInReplacementWindow())
	assert.False(t, f.listening())
	assert.Eventually(t, f.listening, 3*time.Second, 5*time.Millisecond, "it starts again when the window ends")
}

// The trusted device may ask again. Its trust is confirmed, not removed.
func TestPairingRequest_OfTheTrustedDevice(t *testing.T) {
	f := newPairingFixture(t)
	f.trustAddCu("OLD", fingerprintOf("0"))

	f.request(t, "OLD", fingerprintOf("0"), "A")

	trusted, removed, _ := f.reader.lists()
	assert.Equal(t, []string{"OLD"}, trusted)
	assert.Empty(t, removed)
}
