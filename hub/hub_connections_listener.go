package hub

import (
	"crypto/tls"
	"crypto/x509"
	"net"

	"github.com/enbility/ship-go/util"
)

// peerListener accepts the incoming TLS connections and calls onPeer with the SKI of the other
// side as soon as that has proven to have the key of its certificate.
//
// crypto/tls has no hook for that moment: VerifyPeerCertificate and VerifyConnection run before
// the signature is checked, and a certificate alone is public. But in TLS 1.2 (RFC 5246 7.3) the
// server sends ChangeCipherSpec only after the client's CertificateVerify and Finished were
// accepted. Sending it is thus the first sign of a proven key, and it comes before the client
// can complete the handshake, as TC_SHIP_CONN_001 requires for closing an older connection.
//
// In TLS 1.3 nothing of the kind is sent. ServeHTTP then makes up for it.
type peerListener struct {
	net.Listener
	config *tls.Config
	onPeer func(ski string)
}

func (l *peerListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}

	peer := &peerConn{Conn: conn, onPeer: l.onPeer}
	config := l.config.Clone()
	// #nosec G123 // no session is resumed, the server disables session tickets
	config.VerifyPeerCertificate = func(rawCerts [][]byte, chains [][]*x509.Certificate) error {
		if err := l.config.VerifyPeerCertificate(rawCerts, chains); err != nil {
			return err
		}
		_, ski, err := peerCertificate(rawCerts)
		peer.ski = util.NormalizeSKI(ski)
		return err
	}
	return tls.Server(peer, config), nil
}

// the content type of a ChangeCipherSpec record, RFC 5246 6.2.1
const recordTypeChangeCipherSpec = 20

// peerConn is the socket below a TLS connection
type peerConn struct {
	net.Conn
	onPeer func(ski string)

	// the SKI of the certificate presented, until its key is proven. Only used by the goroutine
	// that runs the handshake, and not changed after it.
	ski string
}

func (c *peerConn) Write(b []byte) (int, error) {
	if c.ski != "" && len(b) > 0 && b[0] == recordTypeChangeCipherSpec {
		ski := c.ski
		c.ski = ""
		c.onPeer(ski)
	}
	return c.Conn.Write(b)
}
