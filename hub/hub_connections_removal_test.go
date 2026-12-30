package hub

import (
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/enbility/ship-go/api"
	"github.com/enbility/ship-go/mocks"
	"github.com/enbility/ship-go/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// heldProxy forwards TCP connections to a target. What the target sends is held back until
// release, so a dial through it stays in its TLS handshake.
type heldProxy struct {
	host, port string
	answered   chan struct{}
	release    func()
}

func newHeldProxy(t *testing.T, targetPort int) *heldProxy {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	released, answered := make(chan struct{}), make(chan struct{})
	var releaseOnce, answerOnce sync.Once
	p := &heldProxy{answered: answered, release: func() { releaseOnce.Do(func() { close(released) }) }}
	t.Cleanup(p.release)
	p.host, p.port, err = net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)

	go func() {
		for {
			in, err := listener.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort))
			if err != nil {
				_ = in.Close()
				return
			}
			go func() {
				_, _ = io.Copy(out, in)
				_ = out.Close()
			}()
			go func() {
				first := make([]byte, 1)
				if _, err := io.ReadFull(out, first); err == nil {
					answerOnce.Do(func() { close(answered) })
					<-released
					_, _ = in.Write(first)
					_, _ = io.Copy(in, out)
				}
				_ = in.Close()
			}()
		}
	}()
	return p
}

// Removing a device while the hub is dialling it ends the dial, and the device does not
// become trusted again. The peer is a second hub that trusts this one.
func TestUnregisterDuringDial_DeviceStaysUntrusted(t *testing.T) {
	dutCert, boxCert := certsBySkiOrder(t)
	dut, box := newDUT(t, dutCert), newDUT(t, boxCert)
	box.trust(t, dut.ski)
	service := dut.trust(t, box.ski)
	proxy := newHeldProxy(t, box.port)

	dialled := dut.dial(service, proxy.host, proxy.port)
	<-proxy.answered // the box answered, the dial is in its TLS handshake
	dut.UnregisterRemoteService(api.SKIToServiceIdentity(box.ski))
	proxy.release()

	select {
	case err := <-dialled:
		assert.Error(t, err)
	case <-time.After(4 * time.Second):
		t.Fatal("the dial did not end")
	}
	time.Sleep(time.Second)

	assert.False(t, dut.IsRemoteServiceForSKIPaired(box.ski), "the removed device is trusted again")
	assert.False(t, dut.isSkiConnected(box.ski), "the removed device is connected")
	dut.disconnect.mux.Lock()
	defer dut.disconnect.mux.Unlock()
	assert.Empty(t, dut.disconnect.connected, "the removed device was handed to the application")
}

// A dial whose device was removed is given up on every address.
func TestUnregisterDuringDial_NoFurtherAddressIsTried(t *testing.T) {
	dut, box := newDUT(t, newDeviceCertificate(t, "dut")), newDUT(t, newDeviceCertificate(t, "box"))
	service := dut.trust(t, box.ski)
	proxy := newHeldProxy(t, box.port)
	var port int
	_, err := fmt.Sscan(proxy.port, &port)
	require.NoError(t, err)

	done := make(chan bool, 1)
	go func() {
		done <- dut.tryConnectionViaAddresses(service, &api.MdnsEntry{
			Ski: box.ski, Port: port, Path: "/ship/",
			Addresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("127.0.0.1"), net.ParseIP("127.0.0.1")},
		})
	}()
	<-proxy.answered
	start := time.Now()
	dut.UnregisterRemoteService(api.SKIToServiceIdentity(box.ski))

	select {
	case connected := <-done:
		assert.False(t, connected)
		assert.Less(t, time.Since(start), 2*time.Second)
	case <-time.After(4 * time.Second):
		t.Fatal("the dial goes on")
	}
}

// The hello phase alone does not make a device trusted.
func TestHelloOkDoesNotTrustAnUntrustedDevice(t *testing.T) {
	dut := newDUT(t, newDeviceCertificate(t, "dut"))
	tool := connectWaiting(t, dut, "device")

	dut.HandleShipHandshakeStateUpdate(tool.ski, model.ShipState{State: model.SmeHelloStateOk})

	assert.False(t, dut.IsRemoteServiceForSKIPaired(tool.ski))
	assert.Eventually(t, func() bool { return !dut.isSkiConnected(tool.ski) }, 5*time.Second, 5*time.Millisecond)
}

// Removing a device paired by the Pairing Service with the identity it was stored with, that
// is without a SKI, ends its trust and its live connection.
func TestUnregister_IdentityWithoutSkiClosesTheConnection(t *testing.T) {
	dut := newDUT(t, newDeviceCertificate(t, "dut"))
	tool := newTestTool(t, newDcEventLog(), newDeviceCertificate(t, "box"), policyPassive)
	identity := dut.trustPaired(t, tool.cert, "BOX-1")
	_, err := tool.dialDUT(dut.port, 0)
	require.NoError(t, err)
	require.Eventually(t, func() bool { return dut.isSkiConnected(tool.ski) }, 5*time.Second, 5*time.Millisecond)

	dut.UnregisterRemoteService(identity)

	assert.Nil(t, dut.serviceForTrustedShipID("BOX-1"))
	assert.Eventually(t, func() bool { return !dut.isSkiConnected(tool.ski) }, 5*time.Second, 5*time.Millisecond,
		"the connection must be closed")
}

// A device registered twice, by SKI and by the Pairing Service, is removed completely.
func TestUnregister_RemovesEveryEntryOfTheDevice(t *testing.T) {
	dut := newDUT(t, newDeviceCertificate(t, "dut"))
	certificate := newDeviceCertificate(t, "box")
	ski := skiOfCertificate(t, certificate)
	identity := dut.trustPaired(t, certificate, "BOX-1")
	dut.trust(t, ski)
	require.Equal(t, 2, dut.serviceCount())

	identity.SKI = ski
	dut.UnregisterRemoteService(identity)

	assert.Zero(t, dut.serviceCount())
}

// A connection that ended before it was registered must not keep a slot.
func TestConnectionClosedBeforeRegistrationKeepsNoSlot(t *testing.T) {
	dut := newDUT(t, newDeviceCertificate(t, "dut"))
	conn := mocks.NewShipConnectionInterface(t)
	data := mocks.NewWebsocketDataWriterInterface(t)
	conn.EXPECT().RemoteSKI().Return("ski").Maybe()
	conn.EXPECT().DataHandler().Return(data).Maybe()
	data.EXPECT().IsDataConnectionClosed().Return(true, nil)
	conn.EXPECT().CloseConnection(mock.Anything, mock.Anything, mock.Anything).Maybe()

	dut.registerConnection(conn)
	dut.settleConnection(conn, false)

	assert.Zero(t, dut.connectionCount())
}

// A device that is replaced by one paired by the Pairing Service loses its connection too.
func TestPairingSuccess_ConnectionOfTheReplacedDeviceIsClosed(t *testing.T) {
	dut := newDUT(t, newDeviceCertificate(t, "dut"))
	old := newTestTool(t, newDcEventLog(), newDeviceCertificate(t, "old"), policyPassive)
	dut.trustPaired(t, old.cert, "OLD")
	dut.addCuReplacementTracker.StopTimer("OLD")
	_, err := old.dialDUT(dut.port, 0)
	require.NoError(t, err)
	require.Eventually(t, func() bool { return dut.isSkiConnected(old.ski) }, 5*time.Second, 5*time.Millisecond)

	dut.OnPairingSuccess("NEW", certificateFingerprint(t, newDeviceCertificate(t, "new")))

	assert.NotNil(t, dut.serviceForTrustedShipID("NEW"))
	assert.False(t, dut.IsRemoteServiceForSKIPaired(old.ski))
	assert.Eventually(t, func() bool { return !dut.isSkiConnected(old.ski) }, 5*time.Second, 5*time.Millisecond)
}
