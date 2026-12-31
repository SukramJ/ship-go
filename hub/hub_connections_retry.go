package hub

import (
	"math/rand"
	"time"

	"github.com/enbility/ship-go/api"
	"github.com/enbility/ship-go/logging"
)

// coordinateConnectionInitations coordinates connection initiation attempts to a remote service.
// The entries are all announcements that have its SKI.
func (h *Hub) coordinateConnectionInitations(ski string, entries ...*api.MdnsEntry) {
	// Resolve the service before taking any per-SKI state. UnregisterRemoteService removes
	// the entry concurrently with mDNS processing, and leaving here with
	// connectionAttemptRunning set would block this SKI until the process restarts: the flag
	// is only cleared by the delay timer's callback or by cancelling that timer, and on this
	// path no timer is ever created.
	service := h.serviceForAnnouncements(ski, entries)
	if service == nil {
		return
	}

	if !h.startConnectionAttempt(ski) {
		return
	}

	counter, duration := h.getConnectionInitiationDelayTime(ski)

	logging.Log().Debugf("delaying connection to %s by %s to minimize double connection probability", ski, duration)

	// The timer can be cancelled if needed
	h.startConnectionDelayTimer(ski, duration, func() {
		h.prepareConnectionInitation(ski, counter, entries...)
	})
}

// prepareConnectionInitation is invoked by coordinateConnectionInitations either with a delay or directly
// when initiating a pairing process
func (h *Hub) prepareConnectionInitation(ski string, counter int, entries ...*api.MdnsEntry) {
	again := h.runConnectionAttempt(ski, counter, entries)

	// Reports are ignored while an attempt is running. So it has to end before the entries are
	// requested, otherwise the report can come too early and no further attempt follows.
	h.setConnectionAttemptRunning(ski, false)

	if again {
		h.checkAutoReannounce()
	}
}

// runConnectionAttempt tries to connect to the service. Returns true if a further attempt is
// needed: it failed, it is obsolete, or the connection has already ended.
func (h *Hub) runConnectionAttempt(ski string, counter int, entries []*api.MdnsEntry) bool {
	// check if the current counter is still the same, otherwise this counter is irrelevant
	currentCounter, exists := h.getCurrentConnectionAttemptCounter(ski)
	obsolete := !exists || currentCounter != counter

	// connection attempt is not relevant if the device is no longer paired
	// or it is not queued for pairing
	service := h.serviceForAnnouncements(ski, entries)
	if service == nil || !service.Trusted() {
		return false
	}

	// connection attempt is not relevant if the device is already connected
	if h.isSkiConnected(ski) {
		return false
	}

	if obsolete {
		return true
	}

	// now initiate the connection
	if !h.initateConnection(service, entries...) {
		return true
	}

	// The announced SKI may not be the one of the service, see serviceForAnnouncement
	return h.connectionForService(service) == nil
}

// increaseConnectionAttemptCounter increases the connection attempt counter for the given ski
func (h *Hub) increaseConnectionAttemptCounter(ski string) int {
	h.muxConAttempt.Lock()
	defer h.muxConAttempt.Unlock()

	currentCounter := 0
	if counter, exists := h.connectionAttemptCounter[ski]; exists {
		currentCounter = counter + 1

		if currentCounter >= len(connectionInitiationDelayTimeRanges)-1 {
			currentCounter = len(connectionInitiationDelayTimeRanges) - 1
		}
	}

	h.connectionAttemptCounter[ski] = currentCounter

	return currentCounter
}

// removeConnectionAttemptCounter removes the connection attempt counter for the given ski
func (h *Hub) removeConnectionAttemptCounter(ski string) {
	if ski == "" {
		return
	}

	h.muxConAttempt.Lock()
	defer h.muxConAttempt.Unlock()

	delete(h.connectionAttemptCounter, ski)
	delete(h.connectionAttemptTarget, ski)
}

// nextConnectionTarget returns the number of the target to try next, and counts on
func (h *Hub) nextConnectionTarget(ski string) int {
	h.muxConAttempt.Lock()
	defer h.muxConAttempt.Unlock()

	if h.connectionAttemptTarget == nil {
		h.connectionAttemptTarget = make(map[string]int)
	}
	next := h.connectionAttemptTarget[ski]
	h.connectionAttemptTarget[ski] = next + 1
	return next
}

func (h *Hub) resetConnectionTarget(ski string) {
	h.muxConAttempt.Lock()
	defer h.muxConAttempt.Unlock()

	delete(h.connectionAttemptTarget, ski)
}

// getCurrentConnectionAttemptCounter gets the current attempt counter
func (h *Hub) getCurrentConnectionAttemptCounter(ski string) (int, bool) {
	h.muxConAttempt.RLock()
	defer h.muxConAttempt.RUnlock()

	counter, exists := h.connectionAttemptCounter[ski]

	return counter, exists
}

// getConnectionInitiationDelayTime gets the connection initiation delay time range for a given ski
// returns the current counter and the duration
func (h *Hub) getConnectionInitiationDelayTime(ski string) (int, time.Duration) {
	counter := h.increaseConnectionAttemptCounter(ski)

	h.muxConAttempt.Lock()
	defer h.muxConAttempt.Unlock()

	timeRange := connectionInitiationDelayTimeRanges[counter]

	// get range in Milliseconds
	minRange := timeRange.min * 1000
	maxRange := timeRange.max * 1000

	// #nosec G404
	duration := rand.Intn(maxRange-minRange) + minRange

	return counter, time.Duration(duration) * time.Millisecond
}

// startConnectionAttempt marks a connection attempt as running, unless one already is. Returns
// false in that case.
func (h *Hub) startConnectionAttempt(ski string) bool {
	h.muxConAttempt.Lock()
	defer h.muxConAttempt.Unlock()

	if h.connectionAttemptRunning[ski] {
		return false
	}
	h.connectionAttemptRunning[ski] = true
	return true
}

// setConnectionAttemptRunning sets if a connection attempt is running/in progress
func (h *Hub) setConnectionAttemptRunning(ski string, active bool) {
	h.muxConAttempt.Lock()
	defer h.muxConAttempt.Unlock()

	if !active {
		delete(h.connectionAttemptRunning, ski)
		return
	}
	h.connectionAttemptRunning[ski] = active
}

// isConnectionAttemptRunning returns if a connection attempt is running/in progress
func (h *Hub) isConnectionAttemptRunning(ski string) bool {
	h.muxConAttempt.RLock()
	defer h.muxConAttempt.RUnlock()

	running, exists := h.connectionAttemptRunning[ski]
	if !exists {
		return false
	}

	return running
}
