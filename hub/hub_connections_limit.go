package hub

import (
	"net"
	"net/http"
	"time"

	"github.com/enbility/ship-go/api"
	"github.com/enbility/ship-go/cert"
	"github.com/enbility/ship-go/logging"
	"github.com/enbility/ship-go/util"
)

// waitingConnection is a registered incoming connection of a service that was not trusted
// when it connected.
type waitingConnection struct {
	host  string
	since time.Time
}

// requestIdentifiers returns the SKI and the fingerprint of the certificate an incoming
// request was authenticated with, or empty strings if there is none.
func requestIdentifiers(r *http.Request) (ski, fingerprint string) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", ""
	}
	ski, err := cert.SkiFromCertificate(r.TLS.PeerCertificates[0])
	if err != nil {
		return "", ""
	}
	fingerprint, err = cert.FingerprintFromCertificate(r.TLS.PeerCertificates[0])
	if err != nil {
		return "", ""
	}
	return util.NormalizeSKI(ski), fingerprint
}

func requestHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// isServiceTrusted returns if a service with these identifiers is trusted
func (h *Hub) isServiceTrusted(ski, fingerprint string) bool {
	service := h.ServiceForIdentifier(ski, fingerprint)
	return service != nil && service.Trusted()
}

// trustedSKIs returns the known SKIs of the trusted services
func (h *Hub) trustedSKIs() map[string]bool {
	h.muxReg.RLock()
	defer h.muxReg.RUnlock()

	trusted := make(map[string]bool)
	for _, service := range h.remoteServices {
		if ski := service.SKI(); ski != "" && service.Trusted() {
			trusted[ski] = true
		}
	}
	return trusted
}

// admitConnection decides if an incoming connection may be set up, and counts it until
// release is called, which has to happen once it is registered or was given up. Further calls
// of release do nothing.
//
// The connection limit is there for devices that are not trusted: anyone on the network can
// open such connections, and they wait for the user as long as the application allows it. So
//   - a trusted service is always admitted. There is at most one connection per SKI, so their
//     number is limited by what the user trusts.
//   - a second connection from a SKI that is connected is admitted. It replaces the first one,
//     and SHIP 12.2.2 requires to resolve it by SKI comparison, not to reject it on capacity.
//   - any other service gets a free slot, or takes the one of a service that waits for trust,
//     see longestWaiting. A request of a new device can so always be shown to the user.
func (h *Hub) admitConnection(ski, host string, trusted bool) (release func(), admitted bool) {
	trustedSKIs := h.trustedSKIs() // before muxCon, see CONCURRENCY_GUIDE.md

	h.muxCon.Lock()
	defer h.muxCon.Unlock()

	if _, connected := h.connections[ski]; !trusted && !connected && h.usedSlots() >= h.maxConnections {
		waitingSKI := h.longestWaiting(host, trustedSKIs)
		if waitingSKI == "" {
			logging.Log().Debug("connection limit reached, rejecting new connection", h.usedSlots(), h.maxConnections)
			return nil, false
		}

		logging.Log().Debug("connection limit reached, closing the connection waiting for trust longest", waitingSKI)
		waiting := h.connections[waitingSKI]
		delete(h.connections, waitingSKI)
		delete(h.waitingConnections, waitingSKI)
		go waiting.CloseConnection(false, 0, "connection limit reached")
	}

	if h.connectionsAdmitted == nil {
		h.connectionsAdmitted = make(map[string]int)
	}
	h.connectionsAdmitted[ski]++

	released := false
	return func() {
		h.muxCon.Lock()
		defer h.muxCon.Unlock()

		if released {
			return
		}
		released = true
		if h.connectionsAdmitted[ski]--; h.connectionsAdmitted[ski] <= 0 {
			delete(h.connectionsAdmitted, ski)
		}
	}, true
}

// usedSlots returns the number of connections, including those being set up. Call with muxCon held.
func (h *Hub) usedSlots() int {
	used := len(h.connections)
	for ski := range h.connectionsAdmitted {
		if _, registered := h.connections[ski]; !registered {
			used++
		}
	}
	return used
}

// longestWaiting returns the SKI of the connection that has waited longest for trust, among
// those of the address that has the most of them, counting the new one from newHost. This way
// one address with many connections does not push out the device at another one. Returns an
// empty string if no connection waits for trust. Call with muxCon held.
func (h *Hub) longestWaiting(newHost string, trustedSKIs map[string]bool) string {
	perHost := map[string]int{newHost: 1}
	waiting := make(map[string]waitingConnection)
	for ski, connection := range h.waitingConnections {
		if trustedSKIs[ski] {
			continue
		}
		waiting[ski] = connection
		perHost[connection.host]++
	}

	longest := ""
	for ski, connection := range waiting {
		if longest == "" {
			longest = ski
			continue
		}
		current := waiting[longest]
		if more := perHost[connection.host] - perHost[current.host]; more > 0 ||
			(more == 0 && connection.since.Before(current.since)) {
			longest = ski
		}
	}
	return longest
}

// noteWaiting records that the registered connection of a service without trust came from host.
func (h *Hub) noteWaiting(ski, host string) {
	h.muxCon.Lock()
	defer h.muxCon.Unlock()

	if _, registered := h.connections[ski]; !registered {
		return
	}
	if h.waitingConnections == nil {
		h.waitingConnections = make(map[string]waitingConnection)
	}
	h.waitingConnections[ski] = waitingConnection{host: host, since: time.Now()}
}

// forgetUntrustedService removes the entry of a service that is not trusted once it has no
// connection any more. Any device on the network can create such an entry by connecting.
func (h *Hub) forgetUntrustedService(service *api.ServiceDetails) {
	h.muxReg.Lock()
	defer h.muxReg.Unlock()
	h.muxCon.RLock()
	defer h.muxCon.RUnlock()

	ski := service.SKI()
	_, connected := h.connections[ski]
	if connected || h.connectionsAdmitted[ski] > 0 || service.Trusted() {
		return
	}
	for i, existing := range h.remoteServices {
		if existing == service {
			h.remoteServices = append(h.remoteServices[:i], h.remoteServices[i+1:]...)
			// a request that was not decided has ended with the connection
			if service.ConnectionStateDetail().State() != api.ConnectionStateError {
				service.SetConnectionStateDetail(api.NewConnectionStateDetail(api.ConnectionStateNone, nil))
			}
			return
		}
	}
}

// isServiceKnown returns if this entry is in the registry
func (h *Hub) isServiceKnown(service *api.ServiceDetails) bool {
	h.muxReg.RLock()
	defer h.muxReg.RUnlock()

	for _, existing := range h.remoteServices {
		if existing == service {
			return true
		}
	}
	return false
}
