package hub

import (
	"crypto/tls"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/enbility/ship-go/api"
	"github.com/enbility/ship-go/cert"
	"github.com/enbility/ship-go/mocks"
	"github.com/enbility/ship-go/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newDeviceCertificate returns a certificate of a device of its own.
func newDeviceCertificate(t *testing.T, name string) tls.Certificate {
	t.Helper()
	certificate, err := cert.CreateCertificate("unit", "org", "DE", name)
	require.NoError(t, err)
	return certificate
}

// connectWaiting connects a new device that is not trusted and waits until the hub holds
// its pairing request.
func connectWaiting(t *testing.T, dut *dutHub, name string) *testTool {
	t.Helper()
	tool := newTestTool(t, newDcEventLog(), newDeviceCertificate(t, name), policyPassive)
	conn, err := tool.dialDUT(dut.port, 0)
	require.NoError(t, err, "%s must be admitted", name)
	require.NoError(t, tool.sendCMI(conn))
	require.Eventually(t, func() bool { return dut.isWaitingForTrust(tool.ski) }, 5*time.Second, 5*time.Millisecond,
		"%s must wait for trust", name)
	return tool
}

func (d *dutHub) isWaitingForTrust(ski string) bool {
	conn, ok := d.registeredConnection(ski)
	if !ok {
		return false
	}
	state, _ := conn.ShipHandshakeState()
	return state == model.SmeHelloStatePendingListen
}

func (d *dutHub) serviceCount() int {
	d.muxReg.RLock()
	defer d.muxReg.RUnlock()
	return len(d.remoteServices)
}

// Devices waiting for trust use every slot. A trusted device still gets in, on a
// connection it opens and on one the hub opens.
func TestConnectionLimit_TrustedDeviceIsAdmittedWhenDevicesWaitForTrust(t *testing.T) {
	dut := newDUT(t, newDeviceCertificate(t, "dut"))
	for i := range 10 {
		connectWaiting(t, dut, fmt.Sprintf("waiting-%d", i))
	}

	incoming := newTestTool(t, newDcEventLog(), newDeviceCertificate(t, "incoming"), policyPassive)
	dut.trust(t, incoming.ski)
	_, err := incoming.dialDUT(dut.port, 0)
	require.NoError(t, err, "a trusted device must be admitted")
	require.Eventually(t, func() bool { return dut.isSkiConnected(incoming.ski) }, 5*time.Second, 5*time.Millisecond)

	outgoing := newTestTool(t, newDcEventLog(), newDeviceCertificate(t, "outgoing"), policyPassive)
	host, port := outgoing.address()
	require.NoError(t, <-dut.dial(dut.trust(t, outgoing.ski), host, port), "a trusted device must be dialled")
	assert.True(t, dut.isSkiConnected(outgoing.ski))
}

// A device that asks for trust while every slot is used by waiting devices is admitted and
// its request is held; the device that waited longest gives up its slot.
func TestConnectionLimit_NewDeviceTakesTheSlotOfTheLongestWaiting(t *testing.T) {
	dut := newDUT(t, newDeviceCertificate(t, "dut"))
	dut.SetMaxConnections(3)
	first := connectWaiting(t, dut, "first")
	second := connectWaiting(t, dut, "second")
	third := connectWaiting(t, dut, "third")

	newest := connectWaiting(t, dut, "newest")

	assert.False(t, dut.isSkiConnected(first.ski))
	for _, tool := range []*testTool{second, third, newest} {
		assert.True(t, dut.isWaitingForTrust(tool.ski))
	}
	require.Eventually(t, func() bool { return dut.disconnect.count(first.ski) == 1 }, 5*time.Second, 5*time.Millisecond,
		"the application must learn that the request ended")
	assert.Equal(t, 3, dut.connectionCount())
}

// The slot is taken from the address that holds the most, so one address with many
// connections does not push out a device at another address.
func TestConnectionLimit_SlotIsTakenFromTheAddressHoldingTheMost(t *testing.T) {
	dut := newDUT(t, newDeviceCertificate(t, "dut"))
	dut.SetMaxConnections(3)
	single := connectWaiting(t, dut, "single")
	firstOfMany := connectWaiting(t, dut, "first-of-many")
	connectWaiting(t, dut, "second-of-many")
	dut.muxCon.Lock()
	entry := dut.waitingConnections[single.ski]
	entry.host = "192.0.2.1"
	dut.waitingConnections[single.ski] = entry
	dut.muxCon.Unlock()

	connectWaiting(t, dut, "third-of-many")

	assert.True(t, dut.isWaitingForTrust(single.ski))
	assert.False(t, dut.isSkiConnected(firstOfMany.ski))
}

// Connections that are being set up count, so connecting in parallel does not exceed the limit.
func TestConnectionLimit_CountsConnectionsBeingSetUp(t *testing.T) {
	dut := newDUT(t, newDeviceCertificate(t, "dut"))
	dut.SetMaxConnections(2)

	releaseA, okA := dut.admitConnection("a", "192.0.2.1", false)
	_, okB := dut.admitConnection("b", "192.0.2.2", false)
	_, okC := dut.admitConnection("c", "192.0.2.3", false)
	assert.True(t, okA)
	assert.True(t, okB)
	assert.False(t, okC, "both slots are taken by connections being set up")

	releaseA()
	_, okC = dut.admitConnection("c", "192.0.2.3", false)
	assert.True(t, okC)
}

// The hub keeps nothing about a device that was never trusted once it is gone.
func TestUntrustedServiceIsForgottenOnDisconnect(t *testing.T) {
	dut := newDUT(t, newDeviceCertificate(t, "dut"))
	trusted := newTestTool(t, newDcEventLog(), newDeviceCertificate(t, "trusted"), policyPassive)
	dut.trust(t, trusted.ski)

	for i := range 5 {
		tool := connectWaiting(t, dut, fmt.Sprintf("device-%d", i))
		tool.shutdown()
		require.Eventually(t, func() bool { return dut.disconnect.count(tool.ski) == 1 }, 5*time.Second, 5*time.Millisecond)
	}

	require.Eventually(t, func() bool { return dut.serviceCount() == 1 }, 2*time.Second, 5*time.Millisecond,
		"only the trusted service may be left")
	assert.True(t, dut.IsRemoteServiceForSKIPaired(trusted.ski))
}

// pairingDetailReader records the pairing states the application receives.
type pairingDetailReader struct {
	*stubHubReader
	muxStates sync.Mutex
	states    []api.ConnectionState
}

func (r *pairingDetailReader) ServicePairingDetailUpdate(_ api.ServiceIdentity, detail *api.ConnectionStateDetail) {
	r.muxStates.Lock()
	defer r.muxStates.Unlock()
	r.states = append(r.states, detail.State())
}

// Pairing states are delivered with a delay. A request that ended meanwhile must not be
// reported as waiting: the application has already been told that the device is gone.
func TestNoPairingRequestIsReportedAfterTheDeviceIsGone(t *testing.T) {
	dut := newDUT(t, newDeviceCertificate(t, "dut"))
	reader := &pairingDetailReader{stubHubReader: dut.disconnect}
	dut.hubReader = reader
	reported := func(state model.ShipState) []api.ConnectionState {
		ski := strings.Repeat("a", 40)
		reader.muxStates.Lock()
		reader.states = nil
		reader.muxStates.Unlock()
		service, err := api.NewServiceDetails(ski, "", "")
		require.NoError(t, err)
		require.True(t, dut.addService(service))
		connection := mocks.NewShipConnectionInterface(t)
		connection.EXPECT().RemoteSKI().Return(ski)

		dut.HandleShipHandshakeStateUpdate(ski, state)
		dut.HandleConnectionClosed(connection, false)
		time.Sleep(700 * time.Millisecond) // the delay is 500 ms

		reader.muxStates.Lock()
		defer reader.muxStates.Unlock()
		return reader.states
	}

	assert.NotContains(t, reported(model.ShipState{State: model.SmeHelloStatePendingListen}),
		api.ConnectionStateReceivedPairingRequest)
	assert.Equal(t, []api.ConnectionState{api.ConnectionStateError},
		reported(model.ShipState{State: model.SmeStateError, Error: api.ErrConnectionTimeout}),
		"the reason why it ended is still reported")
}

// A connection of a device that waits for trust does not hide that a trusted one is missing.
func TestMissingTrustedServiceIsLookedForWhileADeviceWaits(t *testing.T) {
	mdns := mocks.NewMdnsInterface(t)
	mdns.EXPECT().AnnounceMdnsEntry().Return(nil).Once()
	mdns.EXPECT().RequestMdnsEntries().Once()
	h := &Hub{mdns: mdns, connections: map[string]api.ShipConnectionInterface{
		"waiting": mocks.NewShipConnectionInterface(t),
	}}
	waiting, err := api.NewServiceDetails("waiting", "", "")
	require.NoError(t, err)
	trusted, err := api.NewServiceDetails("trusted", "", "")
	require.NoError(t, err)
	trusted.SetTrusted(true)
	h.remoteServices = []*api.ServiceDetails{waiting, trusted}

	h.checkAutoReannounce()
}
