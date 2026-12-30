package ship

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/enbility/ship-go/model"
	"github.com/enbility/ship-go/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// SHIP TS 1.1.0, 13.4.4.1.3: the states PENDING_LISTEN and READY_LISTEN, and the switch from
// "pending" to "ready" when the user approves the partner.

func helloMessage(phase model.ConnectionHelloPhaseType, waiting time.Duration) model.ConnectionHello {
	hello := model.ConnectionHello{ConnectionHello: model.ConnectionHelloType{Phase: phase}}
	if waiting > 0 {
		hello.ConnectionHello.Waiting = util.Ptr(uint(waiting.Milliseconds())) // #nosec G115
	}
	return hello
}

var (
	partnerReady   = helloMessage(model.ConnectionHelloPhaseTypeReady, time.Minute)
	partnerPending = helloMessage(model.ConnectionHelloPhaseTypePending, time.Minute)
	partnerAborts  = helloMessage(model.ConnectionHelloPhaseTypeAborted, 0)
	partnerAsks    = model.ConnectionHello{ConnectionHello: model.ConnectionHelloType{
		Phase: model.ConnectionHelloPhaseTypePending, ProlongationRequest: util.Ptr(true),
	}}
)

const (
	sentAborted = `"phase":"aborted"`
	sentRequest = `"prolongationRequest":true`
)

var trustRoles = map[string]struct {
	role  ShipRole
	after model.ShipMessageExchangeState // the state both "ready" lead to
}{
	"server": {ShipRoleServer, model.SmeProtHStateServerListenProposal},
	"client": {ShipRoleClient, model.SmeProtHStateClientListenChoice},
}

// newWaitingConnection waits for the user's decision and has not heard from the partner.
func newWaitingConnection(t *testing.T, role ShipRole) (*ShipConnection, *answeringWriter, *SafeConnectionTracker) {
	t.Helper()
	c, writer, provider := newOrderConnection(t, role, true)
	c.setState(model.SmeHelloStatePendingInit, nil) // starts the timer
	c.setState(model.SmeHelloStatePendingListen, nil)
	return c, writer, provider
}

func (w *answeringWriter) hellos(t *testing.T) []model.ConnectionHelloType {
	t.Helper()
	w.mux.Lock()
	defer w.mux.Unlock()
	var hellos []model.ConnectionHelloType
	for _, text := range w.sent {
		if !strings.Contains(text, `"connectionHello"`) {
			continue
		}
		var hello model.ConnectionHello
		require.NoError(t, json.Unmarshal(JsonFromEEBUSJson([]byte(text)), &hello))
		hellos = append(hellos, hello.ConnectionHello)
	}
	return hellos
}

func TestPendingListen_WaitingOfReadyIsRemembered(t *testing.T) {
	for _, allowWaiting := range []bool{true, false} {
		c, writer, provider := newWaitingConnection(t, ShipRoleServer)
		provider.allowWaitingForTrust = allowWaiting

		c.receive(t, helloMessage(model.ConnectionHelloPhaseTypeReady, 90*time.Second))
		assert.Equal(t, model.SmeHelloStatePendingListen, c.getState())

		// the time to ask for more has come: the reply may take as long as the partner waits
		c.handleState(true, nil)

		assert.Equal(t, 1, writer.count(sentRequest))
		remaining, running := c.handshakeTimerRemaining(timeoutTimerTypeProlongRequestReply)
		require.True(t, running, "allowWaiting %v", allowWaiting)
		assert.InDelta(t, 90*time.Second, remaining, float64(5*time.Second))
	}
}

// Too little time for a prolongation request ends the timers, not the connection.
func TestPendingListen_ReadyWithLittleTimeLeft(t *testing.T) {
	c, writer, _ := newWaitingConnection(t, ShipRoleServer)

	c.receive(t, helloMessage(model.ConnectionHelloPhaseTypeReady, (tHelloProlongMin+tHelloProlongThrInc)/2))

	assert.Equal(t, model.SmeHelloStatePendingListen, c.getState())
	assert.False(t, c.getHandshakeTimerRunning())
	assert.Empty(t, writer.hellos(t))

	assert.True(t, c.ApproveIfPending())
	assert.Equal(t, model.SmeProtHStateServerListenProposal, c.getState())
}

func TestApprove_AfterThePartnerIsReady(t *testing.T) {
	for name, tt := range trustRoles {
		t.Run(name, func(t *testing.T) {
			c, writer, _ := newWaitingConnection(t, tt.role)
			c.receive(t, partnerPending)
			c.receive(t, partnerReady)
			assert.Zero(t, writer.count(sentReady))

			assert.True(t, c.ApproveIfPending())

			assert.Equal(t, tt.after, c.getState())
			assert.Equal(t, 1, writer.count(sentReady))
		})
	}
}

func TestApprove_BeforeThePartnerIsReady(t *testing.T) {
	for name, tt := range trustRoles {
		t.Run(name, func(t *testing.T) {
			c, writer, _ := newWaitingConnection(t, tt.role)
			c.receive(t, partnerPending)

			assert.True(t, c.ApproveIfPending())

			assert.Equal(t, model.SmeHelloStateReadyListen, c.getState())
			remaining, running := c.handshakeTimerRemaining(timeoutTimerTypeWaitForReady)
			assert.True(t, running)
			assert.LessOrEqual(t, remaining, getHelloInitTimeout())
			assert.Zero(t, writer.count(sentAnnounce))
			hellos := writer.hellos(t)
			require.Len(t, hellos, 1)
			assert.Equal(t, model.ConnectionHelloPhaseTypeReady, hellos[0].Phase)
			require.NotNil(t, hellos[0].Waiting)
			assert.InDelta(t, getHelloInitTimeout().Milliseconds(), *hellos[0].Waiting, 50)

			// an update of a partner that is still waiting for its user changes nothing
			c.receive(t, partnerPending)
			assert.Equal(t, model.SmeHelloStateReadyListen, c.getState())
			assert.Len(t, writer.hellos(t), 1)

			c.receive(t, partnerReady)
			assert.Equal(t, tt.after, c.getState())
			assert.Equal(t, 1, writer.count(sentReady))
		})
	}
}

func TestApprove_WhileWaitingForThePartner(t *testing.T) {
	approved := func(t *testing.T) (*ShipConnection, *answeringWriter) {
		c, writer, _ := newWaitingConnection(t, ShipRoleServer)
		c.receive(t, partnerPending)
		require.True(t, c.ApproveIfPending())
		require.Equal(t, model.SmeHelloStateReadyListen, c.getState())
		return c, writer
	}

	t.Run("the partner asks for more time", func(t *testing.T) {
		c, writer := approved(t)
		c.receive(t, partnerAsks)

		assert.Equal(t, model.SmeHelloStateReadyListen, c.getState())
		hellos := writer.hellos(t)
		require.Len(t, hellos, 2)
		assert.Equal(t, model.ConnectionHelloPhaseTypeReady, hellos[1].Phase)
		require.NotNil(t, hellos[1].Waiting)
		assert.InDelta(t, (getHelloInitTimeout() + getHelloIncTimeout()).Milliseconds(), *hellos[1].Waiting, 100)
	})

	t.Run("the partner does not answer", func(t *testing.T) {
		c, writer := approved(t)
		c.setHandshakeTimer(timeoutTimerTypeWaitForReady, 10*time.Millisecond)
		assert.Eventually(t, func() bool { return writer.count(sentAborted) == 1 },
			5*time.Second, 10*time.Millisecond)
		assert.Eventually(t, func() bool { return c.getState() == model.SmeHelloStateAbortDone },
			time.Second, 10*time.Millisecond)
	})

	t.Run("the partner aborts", func(t *testing.T) {
		c, writer := approved(t)
		c.receive(t, partnerAborts)
		assert.Equal(t, model.SmeHelloStateRemoteAbortDone, c.getState())
		assert.False(t, c.getHandshakeTimerRunning())
		assert.Zero(t, writer.count(sentAborted))
	})

	t.Run("the user withdraws", func(t *testing.T) {
		c, writer := approved(t)
		assert.True(t, c.AbortIfPending())
		assert.Equal(t, model.SmeHelloStateAbortDone, c.getState())
		assert.False(t, c.getHandshakeTimerRunning())
		assert.Equal(t, 1, writer.count(sentAborted))
	})

	t.Run("not a hello message", func(t *testing.T) {
		c, writer := approved(t)
		c.receive(t, protocolMessage(c, model.ProtocolHandshakeTypeTypeAnnounceMax))
		assert.Equal(t, model.SmeHelloStateAbortDone, c.getState())
		assert.Equal(t, 1, writer.count(sentAborted))
	})
}

func TestDenial_WhilePending(t *testing.T) {
	for _, partner := range []model.ConnectionHello{partnerPending, partnerReady} {
		c, writer, _ := newWaitingConnection(t, ShipRoleServer)
		c.receive(t, partner)

		assert.True(t, c.AbortIfPending())

		assert.Equal(t, model.SmeHelloStateAbortDone, c.getState())
		assert.False(t, c.getHandshakeTimerRunning())
		assert.Equal(t, 1, writer.count(sentAborted))
		assert.False(t, c.ApproveIfPending())
		assert.Zero(t, writer.count(sentReady))
	}
}

// Our request for more time is not answered yet when the user approves.
func TestApprove_WithAnOpenProlongationRequest(t *testing.T) {
	c, writer, _ := newWaitingConnection(t, ShipRoleServer)
	c.receive(t, partnerPending)
	c.handleState(true, nil)
	require.Equal(t, 1, writer.count(sentRequest))

	assert.True(t, c.ApproveIfPending())
	_, running := c.handshakeTimerRemaining(timeoutTimerTypeWaitForReady)
	assert.True(t, running)

	c.receive(t, partnerPending) // the answer
	assert.Equal(t, model.SmeHelloStateReadyListen, c.getState())
	c.receive(t, partnerReady)
	assert.Equal(t, model.SmeProtHStateServerListenProposal, c.getState())
}

// Messages that arrive during an approval are handled after "ready" is sent, in their order.
func TestApprove_MessagesMeanwhileKeepTheirOrder(t *testing.T) {
	for name, tt := range trustRoles {
		t.Run(name, func(t *testing.T) {
			c, writer, provider := newWaitingConnection(t, tt.role)
			var once sync.Once
			c.infoProvider = &crossingProvider{provider, func() {
				once.Do(func() {
					c.receive(t, partnerPending)
					c.receive(t, partnerAsks)
					c.receive(t, partnerReady)
				})
			}}

			assert.True(t, c.ApproveIfPending())

			assert.Equal(t, tt.after, c.getState())
			// the approval and the answer to the prolongation request
			assert.Equal(t, 2, writer.count(sentReady))
			assert.Zero(t, writer.count(sentPending))
		})
	}
}

// An approval that comes while a message is handled takes effect after that.
func TestHelloEvents_AreLimited(t *testing.T) {
	c, writer, _ := newWaitingConnection(t, ShipRoleServer)
	c.mux.Lock()
	c.helloBusy = true // a message is being handled
	c.mux.Unlock()

	for range maxHelloEvents {
		c.handleEvent(false, []byte("x"))
	}
	assert.False(t, writer.isClosed())
	for range 3 {
		c.handleEvent(false, []byte("x"))
	}
	assert.True(t, writer.isClosed())
	assert.Len(t, c.helloEvents, maxHelloEvents)

	c.finishHelloEvent()
	assert.Empty(t, c.helloEvents)
	assert.False(t, c.helloBusy)
}

func TestApprove_WhileAMessageIsHandled(t *testing.T) {
	c, writer, _ := newWaitingConnection(t, ShipRoleServer)
	writer.answer = func(sent string) {
		if strings.Contains(sent, sentPending) {
			assert.True(t, c.ApproveIfPending())
		}
	}

	c.receive(t, partnerAsks)

	assert.Equal(t, model.SmeHelloStateReadyListen, c.getState())
	hellos := writer.hellos(t)
	require.Len(t, hellos, 2)
	assert.Equal(t, model.ConnectionHelloPhaseTypePending, hellos[0].Phase)
	assert.Equal(t, model.ConnectionHelloPhaseTypeReady, hellos[1].Phase)
}

// A denial that follows such an approval wins.
func TestApprove_WhileAMessageIsHandledThenDenied(t *testing.T) {
	c, writer, _ := newWaitingConnection(t, ShipRoleServer)
	writer.answer = func(sent string) {
		if strings.Contains(sent, sentPending) {
			assert.True(t, c.ApproveIfPending())
			assert.True(t, c.AbortIfPending())
		}
	}

	c.receive(t, partnerAsks)

	assert.Equal(t, model.SmeHelloStateAbortDone, c.getState())
	assert.Zero(t, writer.count(sentReady))
}

func TestApprove_CrossesReadyOfThePartner(t *testing.T) {
	for name, tt := range trustRoles {
		t.Run(name, func(t *testing.T) {
			for range 2000 {
				c, writer, _ := newWaitingConnection(t, tt.role)

				var wg sync.WaitGroup
				wg.Go(func() { c.receive(t, partnerReady) })
				wg.Go(func() { c.ApprovePendingHandshake() })
				wg.Wait()

				require.Equal(t, tt.after, c.getState())
				require.Equal(t, 1, writer.count(sentReady))
				c.stopHandshakeTimer()
			}
		})
	}
}

// SHIP TS 1.1.0, 13.4.4.2.3: once both sides are ready, only the protocol handshake is expected.
func TestProtocolHandshake_HelloIsUnexpected(t *testing.T) {
	for name, tt := range trustRoles {
		t.Run(name, func(t *testing.T) {
			c, writer, _ := newWaitingConnection(t, tt.role)
			c.receive(t, partnerReady)
			require.True(t, c.ApproveIfPending())
			require.Equal(t, tt.after, c.getState())

			c.receive(t, partnerReady)

			assert.Equal(t, model.SmeStateError, c.getState())
			assert.Equal(t, 1, writer.count(`"error":2`))
		})
	}
}
