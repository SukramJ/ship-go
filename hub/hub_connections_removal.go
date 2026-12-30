package hub

import (
	"github.com/enbility/ship-go/api"
	"github.com/enbility/ship-go/logging"
)

// settleConnection completes the registration of a connection. What happened while it was not
// registered yet has not reached it: the connection may have ended, or its service may have
// been removed.
func (h *Hub) settleConnection(connection api.ShipConnectionInterface, outgoing bool) {
	ski := connection.RemoteSKI()

	if closed, _ := connection.DataHandler().IsDataConnectionClosed(); closed {
		h.UnregisterConnectionIfMatch(ski, connection)
		return
	}

	// a service that is not trusted may connect and wait for trust, but is never dialled
	service := h.ServiceForIdentifier(ski, "")
	if service == nil || (outgoing && !service.Trusted()) {
		logging.Log().Debug("closing connection, the service was removed", ski)
		connection.CloseConnection(false, 4500, "User close")
	}
}

// endConnections ends the outgoing connection attempts and the connection of a service whose
// entry was removed.
func (h *Hub) endConnections(service *api.ServiceDetails) {
	h.muxCon.RLock()
	for ski, dial := range h.connectionsInitiating {
		if dial.service == service || ski == service.SKI() {
			dial.cancel()
		}
	}
	h.muxCon.RUnlock()

	// a connection has proven its SKI, which the entry then holds
	if connection := h.connectionForService(service); connection != nil {
		connection.CloseConnection(true, 4500, "User close")
	}
}

// closeUntrusted closes the connection of a service that lost its trust during the handshake.
func (h *Hub) closeUntrusted(ski string) {
	h.muxCon.RLock()
	connection := h.connections[ski]
	h.muxCon.RUnlock()

	if connection != nil {
		logging.Log().Debug("closing connection, the service is not trusted", ski)
		go connection.CloseConnection(false, 4452, "Node rejected by application")
	}
}
