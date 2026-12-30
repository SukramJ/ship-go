package hub

import (
	"crypto/tls"
	"strings"
	"testing"
	"time"

	"github.com/enbility/ship-go/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// trustPaired trusts a device as the Pairing Service does: by SHIP ID and fingerprint, the
// SKI is not known.
func (d *dutHub) trustPaired(t *testing.T, certificate tls.Certificate, shipID string) api.ServiceIdentity {
	t.Helper()
	identity := api.NewServiceIdentity("", certificateFingerprint(t, certificate), shipID)
	identity.PairingType = api.PairingTypeAddCu
	d.RegisterRemoteService(identity)
	require.NotNil(t, d.serviceForTrustedShipID(shipID))
	return identity
}

// The SKI in an mDNS announcement is not proven. An announcement with the SHIP ID of a paired
// device and another SKI must not keep that device from connecting.
func TestAnnouncedSkiIsOnlyAHint_IncomingConnection(t *testing.T) {
	dut := newDUT(t, newDeviceCertificate(t, "dut"))
	box := newTestTool(t, newDcEventLog(), newDeviceCertificate(t, "box"), policyPassive)
	dut.trustPaired(t, box.cert, "BOX-1")
	other := strings.Repeat("b", 40)

	dut.ReportMdnsEntries(map[string]*api.MdnsEntry{
		"other": {Name: "other", Ski: other, Identifier: "BOX-1", Host: "127.0.0.1", Port: freePort(t), Path: "/ship/"},
	}, true)
	defer dut.cancelConnectionDelayTimer(other)

	conn, err := box.dialDUT(dut.port, 0)
	require.NoError(t, err)
	require.NoError(t, box.sendCMI(conn))
	require.Eventually(t, func() bool { return dut.isSkiConnected(box.ski) }, 5*time.Second, 5*time.Millisecond,
		"the paired device must be connected")
	assert.True(t, dut.IsRemoteServiceForSKIPaired(box.ski), "the SKI of its certificate is now known")
	assert.False(t, dut.IsRemoteServiceForSKIPaired(other))
}

// The hub still finds and dials a paired device whose SKI it does not know, also when another
// device announces the same SHIP ID.
func TestAnnouncedSkiIsOnlyAHint_OutgoingConnection(t *testing.T) {
	dutCert, boxCert := certsBySkiOrder(t)
	dut, box := newDUT(t, dutCert), newDUT(t, boxCert)
	other := newDUT(t, newDeviceCertificate(t, "other"))
	box.trust(t, dut.ski)
	dut.trustPaired(t, boxCert, box.localService.ShipID())

	entry := func(name string, d *dutHub) *api.MdnsEntry {
		return &api.MdnsEntry{
			Name: name, Ski: d.ski, Identifier: box.localService.ShipID(),
			Host: "127.0.0.1", Port: d.port, Path: "/ship/",
		}
	}
	dut.ReportMdnsEntries(map[string]*api.MdnsEntry{"other": entry("other", other)}, true)
	dut.ReportMdnsEntries(map[string]*api.MdnsEntry{"other": entry("other", other), "box": entry("box", box)}, true)

	require.Eventually(t, func() bool { return dut.isSkiConnected(box.ski) }, 10*time.Second, 10*time.Millisecond,
		"the paired device must be dialled")
	assert.True(t, dut.IsRemoteServiceForSKIPaired(box.ski))
	assert.False(t, dut.isSkiConnected(other.ski))
}

// The state of a finished connection attempt is dropped, as announcements choose the SKI.
func TestConnectionAttemptStateIsDropped(t *testing.T) {
	h := &Hub{connectionAttemptRunning: map[string]bool{}}
	h.setConnectionAttemptRunning("ski", true)
	assert.True(t, h.isConnectionAttemptRunning("ski"))
	h.setConnectionAttemptRunning("ski", false)
	assert.Empty(t, h.connectionAttemptRunning)
}
