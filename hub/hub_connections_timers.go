package hub

import (
	"time"
)

// connectionDelayTimer manages a cancellable timer for connection delays
type connectionDelayTimer struct {
	timer *time.Timer
	done  chan struct{}
}

// newConnectionDelayTimer creates a new cancellable timer
func newConnectionDelayTimer(duration time.Duration, f func()) *connectionDelayTimer {
	cdt := &connectionDelayTimer{
		done: make(chan struct{}),
	}

	cdt.timer = time.AfterFunc(duration, func() {
		select {
		case <-cdt.done:
			// Timer was cancelled, don't run the function
			return
		default:
			// Timer not cancelled, run the function
			f()
		}
	})

	return cdt
}

// Stop cancels the timer if it hasn't fired yet
func (cdt *connectionDelayTimer) Stop() bool {
	if cdt.timer.Stop() {
		// Timer was stopped before firing
		close(cdt.done)
		return true
	}
	// Timer already fired or was stopped
	return false
}

// storeConnectionDelayTimer stores a timer for a SKI, cancelling any existing timer
func (h *Hub) storeConnectionDelayTimer(ski string, timer *connectionDelayTimer) {
	h.muxTimers.Lock()
	defer h.muxTimers.Unlock()

	h.replaceConnectionDelayTimer(ski, timer)
}

// startConnectionDelayTimer creates and stores a timer for a SKI. No other timer can be stored in
// between, so an attempt that ends quickly does not cancel the one that follows it.
func (h *Hub) startConnectionDelayTimer(ski string, duration time.Duration, f func()) {
	h.muxTimers.Lock()
	defer h.muxTimers.Unlock()

	h.replaceConnectionDelayTimer(ski, newConnectionDelayTimer(duration, f))
}

// replaceConnectionDelayTimer needs to be called with muxTimers held
func (h *Hub) replaceConnectionDelayTimer(ski string, timer *connectionDelayTimer) {
	// Cancel any existing timer
	if existing, ok := h.connectionDelayTimers[ski]; ok {
		existing.Stop()
	}

	h.connectionDelayTimers[ski] = timer
}

// cancelConnectionDelayTimer cancels and removes a timer for a SKI
func (h *Hub) cancelConnectionDelayTimer(ski string) {
	h.muxTimers.Lock()
	defer h.muxTimers.Unlock()

	if timer, ok := h.connectionDelayTimers[ski]; ok {
		canceled := timer.Stop()
		// If Stop returned true the callback won’t run so we reset the flag here; if Stop returned false the in-flight callback’s defer will reset it
		if canceled {
			h.setConnectionAttemptRunning(ski, false)
		}
		delete(h.connectionDelayTimers, ski)
	}
}
