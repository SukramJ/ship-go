package ship

import (
	"github.com/enbility/ship-go/logging"
	"github.com/enbility/ship-go/model"
)

// The hello phase has to keep one order while it waits for the user: messages are handled on the
// websocket read loop, expired timers and the decision of the user on other goroutines. A "ready"
// of the partner decides where an approval leads to (SHIP 13.4.4.1.3), so neither may start
// before the other is done.
//
// No lock is held while the provider is called. What arrives meanwhile is kept and handled next.

// The most events kept while one is being handled. An honest partner sends a few messages in the
// whole phase; one that is not trusted yet must not fill the memory. The number is chosen.
const maxHelloEvents = 16

// a message, or the expiry of the handshake timer if timeout is set
type shipEvent struct {
	timeout bool
	message []byte
}

// handleEvent handles an incoming message or an expired timer
func (c *ShipConnection) handleEvent(timeout bool, message []byte) {
	c.mux.Lock()
	if c.helloBusy {
		if len(c.helloEvents) >= maxHelloEvents {
			c.mux.Unlock()
			logging.Log().Debug(c.RemoteSKI(), "too many messages in the hello phase, closing")
			c.CloseConnection(false, 0, "too many messages")
			return
		}
		c.helloEvents = append(c.helloEvents, shipEvent{timeout, message})
		c.mux.Unlock()
		return
	}
	pending := c.smeState == model.SmeHelloStatePendingListen
	c.helloBusy = pending
	c.mux.Unlock()

	c.handleState(timeout, message)

	if pending {
		c.finishHelloEvent()
	}
}

// finishHelloEvent handles what arrived since helloBusy was set, an approval first, and resets it
func (c *ShipConnection) finishHelloEvent() {
	for {
		c.mux.Lock()
		if c.helloApproved {
			c.helloApproved = false
			// it has no effect if the connection was denied or aborted since
			if c.smeState == model.SmeHelloStatePendingListen {
				c.smeState = model.SmeHelloStateReadyInit
				c.mux.Unlock()
				c.approve()
				continue
			}
		}
		if len(c.helloEvents) == 0 {
			c.helloBusy = false
			c.mux.Unlock()
			return
		}
		event := c.helloEvents[0]
		c.helloEvents = c.helloEvents[1:]
		c.mux.Unlock()

		// the expiry of a timer that was replaced since means nothing
		if event.timeout && c.getHandshakeTimerRunning() {
			continue
		}
		c.handleState(event.timeout, event.message)
	}
}
