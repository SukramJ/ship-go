package ws

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/enbility/ship-go/mocks"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// failingConn fails every write once armed, and records that it was closed.
type failingConn struct {
	net.Conn
	armed, closed atomic.Bool
}

func (c *failingConn) Write(b []byte) (int, error) {
	if c.armed.Load() {
		return 0, errors.New("injected write error")
	}
	return c.Conn.Write(b)
}

func (c *failingConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// dialFailing connects to a server that reads until the connection ends.
func dialFailing(t *testing.T) (*websocket.Conn, *failingConn) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}))
	t.Cleanup(server.Close)

	var socket *failingConn
	dialer := websocket.Dialer{
		NetDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			socket = &failingConn{Conn: conn}
			return socket, nil
		},
	}
	conn, resp, err := dialer.Dial(strings.Replace(server.URL, "http://", "ws://", 1), nil)
	require.NoError(t, err)
	_ = resp.Body.Close()
	t.Cleanup(func() { _ = conn.Close() })
	return conn, socket
}

// A connection that cannot be written to any more has ended, so its socket is closed too. The
// other side could keep it open otherwise, by answering pings.
func TestWriteErrorClosesTheSocket(t *testing.T) {
	conn, socket := dialFailing(t)
	sut := NewWebsocketConnection(conn, "test-ski")

	var closedAtReport atomic.Bool
	reported := make(chan time.Duration, 1)
	reader := mocks.NewWebsocketDataReaderInterface(t)
	reader.EXPECT().HandleIncomingWebsocketMessage(mock.Anything).Maybe()
	reader.EXPECT().ReportConnectionError(mock.Anything).Run(func(error) {
		closedAtReport.Store(socket.closed.Load())
		start := time.Now()
		sut.CloseDataConnection(4001, "") // what the SHIP connection does
		reported <- time.Since(start)
	}).Once()
	sut.InitDataProcessing(reader)

	socket.armed.Store(true)
	require.NoError(t, sut.WriteMessageToWebsocketConnection([]byte{1, 0}))

	select {
	case took := <-reported:
		assert.Less(t, took, 400*time.Millisecond, "there is nothing left to wait for")
	case <-time.After(5 * time.Second):
		t.Fatal("the write error was not reported")
	}
	assert.True(t, closedAtReport.Load(), "the socket must be closed")
	assert.ErrorContains(t, sut.connClosedError(), "injected write error")
}

// The read pump does not wait for itself, so the end of a connection is reported at once.
func TestReadErrorIsReportedAtOnce(t *testing.T) {
	conn, socket := dialFailing(t)
	sut := NewWebsocketConnection(conn, "test-ski")

	reported := make(chan struct{})
	reader := mocks.NewWebsocketDataReaderInterface(t)
	reader.EXPECT().ReportConnectionError(mock.Anything).Run(func(error) { close(reported) }).Once()
	sut.InitDataProcessing(reader)

	_ = socket.Conn.Close()

	select {
	case <-reported:
	case <-time.After(400 * time.Millisecond):
		t.Fatal("the read error was not reported in time")
	}
}
