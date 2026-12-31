package hub

import (
	"strings"
	"testing"

	"github.com/enbility/ship-go/api"
	"github.com/enbility/ship-go/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const (
	shipIDSkiA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	shipIDSkiB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// A SHIP ID belongs to one device. A second one that reports it is not stored under it, and its
// connection ends.
func TestReportedShipIDOfAnotherDeviceIsRefused(t *testing.T) {
	h := setupTestHubForTimer(t)
	h.hubReader = mocks.NewHubReaderInterface(t) // no call is expected
	h.RegisterRemoteService(api.ServiceIdentity{SKI: shipIDSkiA, ShipID: "Z", Fingerprint: strings.Repeat("A", 64)})
	h.RegisterRemoteService(api.SKIToServiceIdentity(shipIDSkiB))

	closed := make(chan struct{})
	connection := mocks.NewShipConnectionInterface(t)
	connection.EXPECT().CloseConnection(true, mock.Anything, mock.Anything).Run(func(bool, int, string) { close(closed) }).Once()
	h.connections[shipIDSkiB] = connection

	h.ReportServiceShipID(shipIDSkiB, "Z")

	<-closed
	assert.Empty(t, h.ServiceForIdentifier(shipIDSkiB, "").ShipID())
	assert.Equal(t, shipIDSkiA, h.serviceForTrustedShipID("Z").SKI())
	assert.ErrorIs(t, h.RegisterServiceShipID(shipIDSkiB, "Z"), api.ErrShipIDMismatch)
}

// The user can approve a waiting device together with its SHIP ID. It is checked on the connection
// that waits, as on every later one (see RegisterRemoteService in the api package).
func TestShipIDGivenWithTheApprovalIsChecked(t *testing.T) {
	h := setupTestHubForTimer(t)
	h.hubReader = mocks.NewHubReaderInterface(t)
	h.RegisterRemoteService(api.ServiceIdentity{SKI: shipIDSkiA, ShipID: "A"})

	assert.ErrorIs(t, h.RegisterServiceShipID(shipIDSkiA, "other"), api.ErrShipIDMismatch)
	assert.Equal(t, "A", h.ServiceForIdentifier(shipIDSkiA, "").ShipID())
}

func TestNewShipIDIsStoredAndReported(t *testing.T) {
	h := setupTestHubForTimer(t)
	reader := mocks.NewHubReaderInterface(t)
	reader.EXPECT().ServiceUpdated(mock.MatchedBy(func(i api.ServiceIdentity) bool { return i.ShipID == "A" })).Twice()
	h.hubReader = reader
	h.RegisterRemoteService(api.SKIToServiceIdentity(shipIDSkiA))

	require.NoError(t, h.RegisterServiceShipID(shipIDSkiA, "A"))
	require.NoError(t, h.RegisterServiceShipID(shipIDSkiA, "A"))
	assert.Equal(t, "A", h.ServiceForIdentifier(shipIDSkiA, "").ShipID())
	assert.NoError(t, h.RegisterServiceShipID(shipIDSkiB, "B"), "a service that is not known any more")
	assert.Nil(t, h.ServiceForIdentifier(shipIDSkiB, ""))
}
