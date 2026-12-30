package ship

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/enbility/ship-go/api"
	"github.com/enbility/ship-go/mocks"
	"github.com/enbility/ship-go/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

// replyingWriter is a peer that answers the init message before the write returns.
type replyingWriter struct {
	reader api.WebsocketDataReaderInterface
	once   sync.Once
	reply  bool

	writeErr error
	handled  chan struct{} // closed once the message sent during the write was handled
	waited   bool          // if closing had to wait for that message in vain
}

func (w *replyingWriter) InitDataProcessing(r api.WebsocketDataReaderInterface) { w.reader = r }

// CloseDataConnection waits a limited time for the reader, as the websocket connection does.
func (w *replyingWriter) CloseDataConnection(int, string) {
	if w.handled == nil {
		return
	}
	select {
	case <-w.handled:
	case <-time.After(100 * time.Millisecond):
		w.waited = true
	}
}

func (w *replyingWriter) IsDataConnectionClosed() (bool, error) { return false, nil }
func (w *replyingWriter) WriteMessageToWebsocketConnection([]byte) error {
	if w.reply {
		w.once.Do(func() {
			done := make(chan struct{})
			w.handled = done
			go func() {
				defer close(done)
				w.reader.HandleIncomingWebsocketMessage(model.ShipInit)
			}()
			select {
			case <-done:
			case <-time.After(50 * time.Millisecond):
			}
		})
	}
	return w.writeErr
}

func startTestProvider(t *testing.T) *mocks.ShipConnectionInfoProviderInterface {
	p := mocks.NewShipConnectionInfoProviderInterface(t)
	p.EXPECT().HandleShipHandshakeStateUpdate(mock.Anything, mock.Anything).Maybe()
	p.EXPECT().IsRemoteServiceForSKIPaired(mock.Anything).Return(true).Maybe()
	p.EXPECT().HandleConnectionClosed(mock.Anything, mock.Anything).Maybe()
	return p
}

// closeCounter counts the closed connections. The mock would print the connection, which reads
// it without its locks.
type closeCounter struct {
	*mocks.ShipConnectionInfoProviderInterface
	closed atomic.Int32
}

func (p *closeCounter) HandleConnectionClosed(api.ShipConnectionInterface, bool) { p.closed.Add(1) }

func TestInitReplyDuringSendIsNotLost(t *testing.T) {
	c := NewConnectionHandler(startTestProvider(t), &replyingWriter{reply: true}, ShipRoleClient, "local", "ski", "remote")
	defer c.stopHandshakeTimer()
	c.Run()
	assert.Eventually(t, func() bool { return c.getState() == model.SmeHelloStateReadyListen }, time.Second, time.Millisecond)
}

func TestInitReceivedDuringStartIsNotLost(t *testing.T) {
	c := NewConnectionHandler(startTestProvider(t), &replyingWriter{}, ShipRoleServer, "local", "ski", "remote")
	defer c.stopHandshakeTimer()

	// hold the state, so that Run and the message meet in the initial state
	c.mux.Lock()
	var wg sync.WaitGroup
	wg.Go(c.Run)
	wg.Go(func() { c.HandleIncomingWebsocketMessage(model.ShipInit) })
	time.Sleep(20 * time.Millisecond)
	c.mux.Unlock()
	// taking it again makes the mutex serve those waiting in turn: both read the state
	// before one of them changes it
	c.mux.Lock()
	time.Sleep(20 * time.Millisecond)
	c.mux.Unlock()
	wg.Wait()

	assert.Equal(t, model.SmeHelloStateReadyListen, c.getState())
}

func TestInitReceivedBeforeRunIsNotLost(t *testing.T) {
	c := NewConnectionHandler(startTestProvider(t), &replyingWriter{}, ShipRoleServer, "local", "ski", "remote")
	defer c.stopHandshakeTimer()
	c.HandleIncomingWebsocketMessage(model.ShipInit)
	c.Run()
	assert.Equal(t, model.SmeHelloStateReadyListen, c.getState())
}

// The start ends with an error while a message waits for it. The connection has to be closed
// once, and neither the start nor the message may block.
func TestInitSendFailsWhileAMessageWaits(t *testing.T) {
	provider := &closeCounter{ShipConnectionInfoProviderInterface: startTestProvider(t)}
	writer := &replyingWriter{reply: true, writeErr: errors.New("write failed")}
	c := NewConnectionHandler(provider, writer, ShipRoleClient, "local", "ski", "remote")

	ended := make(chan struct{})
	go func() {
		defer close(ended)
		c.Run()
	}()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the start blocks")
	}
	select {
	case <-writer.handled:
	case <-time.After(5 * time.Second):
		t.Fatal("the message blocks")
	}

	assert.Equal(t, int32(1), provider.closed.Load())
	assert.True(t, writer.waited, "the message has to wait for the start")
	assert.Equal(t, model.SmeStateError, c.getState())
	assert.False(t, c.getHandshakeTimerRunning())
}
