package hub

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/enbility/ship-go/api"
	"github.com/enbility/ship-go/cert"
	"github.com/enbility/ship-go/logging"
	"github.com/enbility/ship-go/ship"
	"github.com/enbility/ship-go/util"
	"github.com/enbility/ship-go/ws"
	"github.com/gorilla/websocket"
)

// verifyPeerCertificate validates the peer certificate for WebSocket connections.
//
// This is the SHIP-TS-SEC-01/02 enforcement point for the server role (TC_SHIP_SEC_001 §4.4.1
// step 1, TC_SHIP_SEC_002 §4.4.2 step 2): cert.SkiFromCertificate recomputes SHA-1 over the
// public key and rejects the certificate if the SKI field does not match it, so a spoofed
// client certificate fails here - while the TLS handshake is still running - and crypto/tls
// answers with a bad_certificate alert instead of completing the WebSocket upgrade. There is
// no need to repeat that comparison in this function.
//
// It must not act on the identity of the peer: the TLS stack checks only later that the peer has
// the key that belongs to the certificate, see peerListener.
func (h *Hub) verifyPeerCertificate(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	certificate, ski, err := peerCertificate(rawCerts)
	if err != nil {
		return err
	}

	// Log certificate expiration warnings (per SHIP spec 12.1.1)
	// This does not affect the connection - we log but still allow communication
	cert.LogCertificateExpiration(certificate, ski)

	return nil
}

// peerCertificate returns the certificate of the peer and its SKI. That is the first one sent, the
// only one the peer has to prove the key of. SHIP certificates are locally signed, so there is no
// need for others.
func peerCertificate(rawCerts [][]byte) (*x509.Certificate, string, error) {
	if len(rawCerts) == 0 {
		return nil, "", errors.New("no certificate provided")
	}
	certificate, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return nil, "", err
	}
	ski, err := cert.SkiFromCertificate(certificate)
	if err != nil {
		return nil, "", fmt.Errorf("no valid SKI provided in certificate: %w", err)
	}
	return certificate, ski, nil
}

// retireDialFor ends an outgoing connection attempt to a peer that is connecting to us.
//
// SHIP 12.2.2: "The SHIP node with the greater SKI SHOULD check for double connections directly
// during the TLS handshake." Call it only once the peer has proven the key of its certificate.
// It never rejects the incoming connection - it only retires the older one.
//
// "During the handshake" only holds under TLS 1.2, which SHIP 9 mandates: in TLS 1.3 the client is
// done as soon as it has sent its Finished, before the server processes the client certificate.
// Against a peer that negotiates TLS 1.3 the older connection is still retired, by ServeHTTP.
func (h *Hub) retireDialFor(remoteSKI string) {
	if resolveDoubleConnection(h.localService.SKI(), remoteSKI) == dcAdopt {
		h.supersedeForIncoming(remoteSKI)
	}
}

// serverReadTimeout is the time a peer has for the TLS handshake, and then for its request. It does
// not apply to an established websocket connection.
const serverReadTimeout = 10 * time.Second

// startWebsocketServer starts the SHIP websocket server
func (h *Hub) startWebsocketServer() error {
	addr := fmt.Sprintf(":%d", h.port)
	logging.Log().Debug("starting websocket server on", addr)

	h.httpServer = &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: serverReadTimeout,
		// also limits a request whose body does not arrive
		ReadTimeout: serverReadTimeout,
		// a websocket connection starts with an HTTP/1.1 request, so no HTTP/2
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		TLSConfig: &tls.Config{
			NextProtos:             []string{"http/1.1"},
			Certificates:           []tls.Certificate{h.certificate},
			ClientAuth:             tls.RequireAnyClientCert, // SHIP 9: Client authentication is required
			CipherSuites:           cert.CipherSuites,        // #nosec G402 // SHIP 9.1: the ciphers are reported insecure but are defined to be used by SHIP
			VerifyPeerCertificate:  h.verifyPeerCertificate,
			MinVersion:             tls.VersionTLS12, // SHIP 9: Mandatory TLS version
			SessionTicketsDisabled: true,             // SHIP 9.6: Disable session resumption to prevent bypassing VerifyPeerCertificate
		},
	}

	// a connection that was not upgraded has no further use
	h.httpServer.SetKeepAlivesEnabled(false)

	server := h.httpServer
	serverStarted := h.serverStarted // capture for goroutine; prevents closing a replaced channel
	go func() {
		listener, err := net.Listen("tcp", addr)
		if err == nil {
			err = server.Serve(&peerListener{Listener: listener, config: server.TLSConfig, onPeer: h.retireDialFor})
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logging.Log().Error("websocket server error:", err)
			h.serverStartErr = err
		}
		close(serverStarted)
	}()

	return nil
}

// ServeHTTP handles incoming HTTP connection requests
func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Check connection limit before accepting new connections.
	requestSKI, requestFingerprint := requestIdentifiers(r)
	release, admitted := h.admitConnection(requestSKI, requestHost(r), h.isServiceTrusted(requestSKI, requestFingerprint))
	if !admitted {
		http.Error(w, "Connection limit reached", http.StatusServiceUnavailable)
		return
	}
	defer release()

	// the TLS handshake is complete, so the peer has the key that belongs to its certificate
	if requestSKI != "" {
		h.retireDialFor(requestSKI)
	}

	upgrader := websocket.Upgrader{
		CheckOrigin:  func(r *http.Request) bool { return true },
		Subprotocols: []string{api.ShipWebsocketSubProtocol}, // SHIP 10.2: Sub protocol "ship" is required
	}

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		logConnectionError(err, "websocket upgrade failed:")
		return
	}

	// check if the client supports the ship sub protocol
	if conn.Subprotocol() != api.ShipWebsocketSubProtocol {
		logging.Log().Error("client does not support the ship sub protocol")
		h.safeClose(conn, "rejected connection")
		return
	}

	// check if the clients certificate provides a SKI
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		logging.Log().Error("client certificate validation failed: no certificate provided")
		h.safeClose(conn, "rejected connection")
		return
	}

	ski, err := cert.SkiFromCertificate(r.TLS.PeerCertificates[0])
	if err != nil {
		logConnectionError(err, "client certificate SKI extraction failed:")
		h.safeClose(conn, "rejected connection")
		return
	}

	fingerprint, err := cert.FingerprintFromCertificate(r.TLS.PeerCertificates[0])
	if err != nil {
		logConnectionError(err, "client certificate fingerprint extraction failed:")
		h.safeClose(conn, "rejected connection")
		return
	}

	// Log certificate expiration warnings (per SHIP spec 12.1.1)
	// This does not affect the connection - we log but still allow communication
	cert.LogCertificateExpiration(r.TLS.PeerCertificates[0], ski)

	// Set read limit to prevent DoS attacks
	conn.SetReadLimit(ws.MaxMessageSize)

	// normalize the incoming SKI
	ski = util.NormalizeSKI(ski)
	logging.Log().Debug("incoming connection request from", ski)

	// Build a candidate from what the TLS handshake just gave us and merge
	// it into the registry. This single call handles all four cases:
	// new entry, SKI-on-existing-fingerprint-only entry, fingerprint-on-
	// existing-SKI-only entry, and exact match.
	candidate, candErr := api.NewServiceDetails(ski, fingerprint, "")
	if candErr != nil {
		logging.Log().Error("incoming connection: invalid identifiers", "ski", ski, "error", candErr)
		h.safeClose(conn, "rejected connection")
		return
	}
	service, mergeErr := h.mergeOrAddService(candidate)
	if mergeErr != nil {
		logging.Log().Error("incoming connection rejected: identifier conflict",
			"ski", ski, "fingerprint", fingerprint, "error", mergeErr)
		h.safeClose(conn, "identifier conflict")
		return
	}

	connectionStateDetail := service.ConnectionStateDetail()
	if connectionStateDetail.State() == api.ConnectionStateQueued {
		connectionStateDetail.SetState(api.ConnectionStateReceivedPairingRequest)
		// Convert SKI to ServiceIdentity for callback
		pairingIdentity := service.ToServiceIdentity()
		h.hubReader.ServicePairingDetailUpdate(pairingIdentity, connectionStateDetail)
	}

	// SHIP 12.2.2: if this is a second connection to the same SKI, the node with the
	// bigger SKI keeps the most recent one and closes the others - which is what
	// registerConnection does when it displaces the older connection.
	if h.doubleConnectionAction(service.SKI()) == dcPark {
		logging.Log().Debug("double connection on the smaller-SKI side, keeping the most recent one for now", service.SKI())
	}

	waiting := !service.Trusted()
	h.startShipConnection(conn, service, ship.ShipRoleServer)
	if waiting {
		h.noteWaiting(service.SKI(), requestHost(r))
	}

	// the connection may have ended before it was registered
	release()
	h.forgetUntrustedService(service)
}
