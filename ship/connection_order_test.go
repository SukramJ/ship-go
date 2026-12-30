package ship

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/enbility/ship-go/api"
	"github.com/enbility/ship-go/model"
	"github.com/enbility/ship-go/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// answeringWriter is a peer whose answer is handled, as far as possible, before the write that
// caused it returns.
type answeringWriter struct {
	mux    sync.Mutex
	sent   []string
	answer func(sent string) // called on another goroutine
	closed bool
}

func (w *answeringWriter) InitDataProcessing(api.WebsocketDataReaderInterface) {}
func (w *answeringWriter) CloseDataConnection(int, string) {
	w.mux.Lock()
	defer w.mux.Unlock()
	w.closed = true
}
func (w *answeringWriter) IsDataConnectionClosed() (bool, error) { return false, nil }
func (w *answeringWriter) WriteMessageToWebsocketConnection(msg []byte) error {
	text := string(msg[1:])
	w.mux.Lock()
	w.sent = append(w.sent, text)
	w.mux.Unlock()

	if w.answer != nil {
		done := make(chan struct{})
		go func() {
			defer close(done)
			w.answer(text)
		}()
		select {
		case <-done:
		case <-time.After(100 * time.Millisecond):
		}
	}
	return nil
}

func (w *answeringWriter) isClosed() bool {
	w.mux.Lock()
	defer w.mux.Unlock()
	return w.closed
}

func (w *answeringWriter) count(part string) int {
	w.mux.Lock()
	defer w.mux.Unlock()
	n := 0
	for _, text := range w.sent {
		if strings.Contains(text, part) {
			n++
		}
	}
	return n
}

const (
	sentReady    = `"phase":"ready"`
	sentPending  = `"phase":"pending"`
	sentAnnounce = `"announceMax"`
	sentSelect   = `"select"`
)

func newOrderConnection(t *testing.T, role ShipRole, paired bool) (*ShipConnection, *answeringWriter, *SafeConnectionTracker) {
	t.Helper()
	provider := NewSafeConnectionTracker()
	provider.isRemoteServicePaired = paired
	writer := &answeringWriter{}
	c := NewConnectionHandler(provider, writer, role, "local", "ski", "remote")
	t.Cleanup(func() { c.stopHandshakeTimer() })
	return c, writer, provider
}

func (c *ShipConnection) receive(t *testing.T, message any) {
	msg, err := c.shipMessage(model.MsgTypeControl, message)
	assert.NoError(t, err)
	c.handleShipMessage(false, msg)
}

func protocolMessage(c *ShipConnection, typ model.ProtocolHandshakeTypeType) model.MessageProtocolHandshake {
	message := c.protocolHandshake()
	message.MessageProtocolHandshake.HandshakeType = typ
	return message
}

// The peer answers "ready" with its protocol proposal at once.
func TestApprove_AnswerToReadyIsNotLost(t *testing.T) {
	c, writer, _ := newOrderConnection(t, ShipRoleServer, true)
	c.setState(model.SmeHelloStatePendingListen, nil)
	c.receive(t, partnerReady)
	writer.answer = func(sent string) {
		if strings.Contains(sent, sentReady) {
			c.receive(t, protocolMessage(c, model.ProtocolHandshakeTypeTypeAnnounceMax))
		}
	}

	assert.True(t, c.ApproveIfPending())

	assert.Equal(t, model.SmeProtHStateServerListenConfirm, c.getState())
	assert.Equal(t, 1, writer.count(sentReady))
	assert.Equal(t, 1, writer.count(sentSelect))
}

func TestApprove_AnswerToTheProposalIsNotLost(t *testing.T) {
	c, writer, _ := newOrderConnection(t, ShipRoleClient, true)
	c.setState(model.SmeHelloStatePendingListen, nil)
	c.receive(t, partnerReady)
	writer.answer = func(sent string) {
		if strings.Contains(sent, sentAnnounce) {
			c.receive(t, protocolMessage(c, model.ProtocolHandshakeTypeTypeSelect))
		}
	}

	assert.True(t, c.ApproveIfPending())

	assert.Equal(t, model.SmePinStateCheckListen, c.getState())
	assert.Equal(t, 1, writer.count(sentReady))
}

// crossingProvider lets a message of the peer arrive while the approval is being checked.
type crossingProvider struct {
	*SafeConnectionTracker
	arrive func()
}

func (p *crossingProvider) AllowWaitingForTrust(ski string) bool {
	p.arrive()
	return p.SafeConnectionTracker.AllowWaitingForTrust(ski)
}

func TestApprove_CrossingMessageDoesNotRepeatReady(t *testing.T) {
	c, writer, provider := newOrderConnection(t, ShipRoleServer, true)
	c.infoProvider = &crossingProvider{provider, func() {
		c.receive(t, model.ConnectionHello{ConnectionHello: model.ConnectionHelloType{
			Phase: model.ConnectionHelloPhaseTypeReady, Waiting: util.Ptr(uint(60000)),
		}})
	}}
	c.setState(model.SmeHelloStatePendingListen, nil)

	assert.True(t, c.ApproveIfPending())

	assert.Equal(t, 1, writer.count(sentReady))
	assert.Equal(t, model.SmeProtHStateServerListenProposal, c.getState())
}

func TestApprove_NothingIsPromisedIfItFails(t *testing.T) {
	c, writer, _ := newOrderConnection(t, ShipRoleServer, false)
	c.setState(model.SmeHelloStatePendingListen, nil)

	assert.False(t, c.ApproveIfPending())

	assert.Equal(t, model.SmeHelloStateAbortDone, c.getState())
	assert.Zero(t, writer.count(sentReady))
}

// The service becomes trusted after its trust was checked and before the connection waits for it.
func TestPendingInit_TrustGivenMeanwhileIsNotLost(t *testing.T) {
	c, writer, provider := newOrderConnection(t, ShipRoleServer, false)
	writer.answer = func(sent string) {
		if strings.Contains(sent, sentPending) {
			provider.mu.Lock()
			provider.isRemoteServicePaired = true
			provider.mu.Unlock()
			c.ApprovePendingHandshake()
		}
	}

	c.setAndHandleState(model.SmeHelloState)

	assert.Equal(t, model.SmeHelloStateReadyListen, c.getState())
	assert.Equal(t, 1, writer.count(sentReady))

	c.receive(t, partnerReady)
	assert.Equal(t, model.SmeProtHStateServerListenProposal, c.getState())
}

// The answer to a prolongation request sets the time of the next one. It must not be replaced by
// the time to wait for that answer.
func TestProlongation_AnswerSetsTheTimer(t *testing.T) {
	for _, allowWaiting := range []bool{true, false} {
		c, writer, provider := newOrderConnection(t, ShipRoleServer, false)
		provider.allowWaitingForTrust = allowWaiting
		c.setState(model.SmeHelloStatePendingListen, nil)
		c.lastReceivedWaitingValue = 60 * time.Second
		c.setHandshakeTimerType(timeoutTimerTypeSendProlongationRequest)
		writer.answer = func(sent string) {
			if strings.Contains(sent, `"prolongationRequest":true`) {
				c.receive(t, model.ConnectionHello{ConnectionHello: model.ConnectionHelloType{
					Phase: model.ConnectionHelloPhaseTypeReady, Waiting: util.Ptr(uint(60000)),
				}})
			}
		}

		c.handleState(true, nil)

		remaining, running := c.handshakeTimerRemaining(timeoutTimerTypeSendProlongationRequest)
		require.True(t, running, "allowWaiting %v", allowWaiting)
		assert.LessOrEqual(t, remaining, 30*time.Second)
	}
}

func TestProlongation_TimeToWaitWithoutAKnownValue(t *testing.T) {
	c, _, provider := newOrderConnection(t, ShipRoleServer, false)
	provider.allowWaitingForTrust = false
	c.setState(model.SmeHelloStatePendingListen, nil)
	c.setHandshakeTimerType(timeoutTimerTypeSendProlongationRequest)

	c.handleState(true, nil)

	remaining, running := c.handshakeTimerRemaining(timeoutTimerTypeProlongRequestReply)
	assert.True(t, running)
	assert.Greater(t, remaining, getHelloInitTimeout())
}
