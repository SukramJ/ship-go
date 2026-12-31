package ship

import (
	"errors"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/enbility/ship-go/api"
	"github.com/enbility/ship-go/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// endedWriter is a websocket whose connection has ended.
type endedWriter struct {
	answeringWriter
	ended   atomic.Bool
	failing atomic.Bool
}

func (w *endedWriter) IsDataConnectionClosed() (bool, error) {
	if w.ended.Load() {
		return true, api.ErrConnectionClosed
	}
	return false, nil
}

func (w *endedWriter) WriteMessageToWebsocketConnection(msg []byte) error {
	if w.ended.Load() || w.failing.Load() {
		return errors.New("write failed")
	}
	return w.answeringWriter.WriteMessageToWebsocketConnection(msg)
}

func newEndedConnection(t *testing.T, state model.ShipMessageExchangeState) (*ShipConnection, *endedWriter, *SafeConnectionTracker) {
	t.Helper()
	provider := NewSafeConnectionTracker()
	writer := &endedWriter{}
	c := NewConnectionHandler(provider, writer, ShipRoleServer, "local", "ski", "remote")
	t.Cleanup(func() { c.stopHandshakeTimer() })
	c.setState(state, nil)
	return c, writer, provider
}

func closedOnce(p *SafeConnectionTracker) func() bool {
	return func() bool { return len(p.GetConnectionClosedCalls()) == 1 }
}

// The socket can end before the application closes the connection. There is no one left to
// announce the termination to, but the connection still has to be reported as closed.
func TestCloseConnection_SocketAlreadyClosed(t *testing.T) {
	for _, state := range []model.ShipMessageExchangeState{
		model.SmeAccessMethodsRequest, model.SmeStateApproved, model.SmeStateComplete,
	} {
		c, writer, provider := newEndedConnection(t, state)
		writer.ended.Store(true)

		done := make(chan struct{})
		go func() {
			defer close(done)
			c.CloseConnection(true, 0, "")
		}()

		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatalf("CloseConnection does not return in state %v", state)
		}
		require.Eventually(t, closedOnce(provider), time.Second, 5*time.Millisecond)
		assert.Empty(t, writer.sent)
	}
}

// The other side closed the connection while its access methods were awaited, so there is no
// timeout to report any more.
func TestCloseMessageEndsTheTimer(t *testing.T) {
	c, _, provider := newEndedConnection(t, model.SmeAccessMethodsRequest)
	c.setHandshakeTimer(timeoutTimerTypeWaitForReady, 100*time.Millisecond)

	c.receive(t, model.ConnectionClose{ConnectionClose: model.ConnectionCloseType{Phase: model.ConnectionClosePhaseTypeConfirm}})

	time.Sleep(300 * time.Millisecond)
	assert.Len(t, provider.GetConnectionClosedCalls(), 1)
	assert.Equal(t, model.SmeAccessMethodsRequest, c.getState())
}

// Messages that arrive between the abort and the close change nothing.
func TestAbort_FurtherMessagesStartNothing(t *testing.T) {
	for _, state := range []model.ShipMessageExchangeState{model.SmeHelloStateAbortDone, model.SmeHelloStateRemoteAbortDone} {
		c, _, provider := newEndedConnection(t, state)
		c.handleState(false, nil)
		before := runtime.NumGoroutine()

		for range 1000 {
			c.receive(t, partnerPending)
		}

		assert.Less(t, runtime.NumGoroutine()-before, 50)
		require.Eventually(t, closedOnce(provider), 3*time.Second, 10*time.Millisecond, "the connection is closed after the delay")
	}
}

// blockingProvider reports the end of a connection to an application that needs a lock for it.
type blockingProvider struct {
	*SafeConnectionTracker
	lock chan struct{}
}

func (p *blockingProvider) HandleConnectionClosed(c api.ShipConnectionInterface, completed bool) {
	<-p.lock
	p.SafeConnectionTracker.HandleConnectionClosed(c, completed)
}

// The SPINE layer writes while it holds a lock that it also needs to handle the disconnect.
func TestWriteOnAnEndedConnectionDoesNotWaitForTheClose(t *testing.T) {
	for name, prepare := range map[string]func(*endedWriter){
		"closed socket": func(w *endedWriter) { w.ended.Store(true) },
		"failed write":  func(w *endedWriter) { w.failing.Store(true) },
	} {
		t.Run(name, func(t *testing.T) {
			provider := &blockingProvider{NewSafeConnectionTracker(), make(chan struct{})}
			writer := &endedWriter{}
			c := NewConnectionHandler(provider, writer, ShipRoleServer, "local", "ski", "remote")
			c.setState(model.SmeStateComplete, nil)
			prepare(writer)

			done := make(chan struct{})
			before := runtime.NumGoroutine()
			go func() {
				defer close(done)
				for range 1000 {
					c.WriteShipMessageWithPayload([]byte(`{"datagram":{}}`))
				}
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("the write waits for the application")
			}
			assert.Less(t, runtime.NumGoroutine()-before, 50)

			close(provider.lock)
			require.Eventually(t, closedOnce(provider.SafeConnectionTracker), time.Second, 5*time.Millisecond)
		})
	}
}
