package hub

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// dialPlainTLS opens a TLS connection to the hub without upgrading it to a websocket.
func dialPlainTLS(t *testing.T, port int, config *tls.Config) (*tls.Conn, error) {
	t.Helper()
	config.InsecureSkipVerify = true // #nosec G402 // SHIP 12.1: certificates are locally signed
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp",
		fmt.Sprintf("127.0.0.1:%d", port), config)
	if err == nil {
		t.Cleanup(func() { _ = conn.Close() })
	}
	return conn, err
}

// The server is there for websocket connections. Anything else ends with the answer, or when the
// request does not get complete in time.
func TestServerClosesConnectionsThatAreNotUpgraded(t *testing.T) {
	dut := newDUT(t, newDeviceCertificate(t, "dut"))

	for name, request := range map[string]string{
		"no upgrade":   "GET /ship/ HTTP/1.1\r\nHost: dut\r\n\r\n",
		"missing body": "POST /ship/ HTTP/1.1\r\nHost: dut\r\nContent-Length: 100000\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			conn, err := dialPlainTLS(t, dut.port, &tls.Config{
				Certificates: []tls.Certificate{newDeviceCertificate(t, "device")},
			})
			require.NoError(t, err)
			_, err = conn.Write([]byte(request))
			require.NoError(t, err)

			require.NoError(t, conn.SetReadDeadline(time.Now().Add(serverReadTimeout+3*time.Second)))
			_, err = io.Copy(io.Discard, conn)
			assert.False(t, errors.Is(err, os.ErrDeadlineExceeded), "the server keeps the connection open")
		})
	}
}

func TestServerOffersNoHTTP2(t *testing.T) {
	dut := newDUT(t, newDeviceCertificate(t, "dut"))
	conn, err := dialPlainTLS(t, dut.port, &tls.Config{
		Certificates: []tls.Certificate{newDeviceCertificate(t, "device")},
		NextProtos:   []string{"h2", "http/1.1"},
	})
	require.NoError(t, err)
	assert.Equal(t, "http/1.1", conn.ConnectionState().NegotiatedProtocol)
}

// inFlightDial returns the state of an outgoing dial of the hub to a trusted peer.
func inFlightDial(t *testing.T) (dut *dutHub, peerCert tls.Certificate, dial *dialState) {
	t.Helper()
	dutCert, peerCert := certsBySkiOrder(t) // the DUT has the larger SKI, so it decides
	dut = newDUT(t, dutCert)
	dial = newDialState()
	dut.muxCon.Lock()
	dut.connectionsInitiating[skiOfCertificate(t, peerCert)] = dial
	dut.muxCon.Unlock()
	return dut, peerCert, dial
}

// A certificate is public. Only the device that has its key takes over the connection.
func TestDialEndsOnlyForAPeerThatHasTheKey(t *testing.T) {
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(tls.VersionName(version), func(t *testing.T) {
			dut, peerCert, dial := inFlightDial(t)
			copied := tls.Certificate{
				Certificate: peerCert.Certificate,
				PrivateKey:  newDeviceCertificate(t, "other").PrivateKey,
			}
			connect := func(certificate tls.Certificate) error {
				conn, err := dialPlainTLS(t, dut.port, &tls.Config{
					Certificates: []tls.Certificate{certificate}, MinVersion: version, MaxVersion: version,
				})
				if err != nil {
					return err
				}
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = io.WriteString(conn, "GET /ship/ HTTP/1.1\r\nHost: dut\r\n\r\n")
				answer, err := io.ReadAll(conn)
				if !strings.HasPrefix(string(answer), "HTTP/1.1 400") {
					return fmt.Errorf("no answer: %w", err)
				}
				return nil
			}

			require.Error(t, connect(copied), "the handshake must fail without the key")
			assert.False(t, dial.wasSuperseded(), "the dial goes on")

			require.NoError(t, connect(peerCert))
			assert.True(t, dial.wasSuperseded(), "the dial gives way to the device itself")
		})
	}
}

// Only the first certificate is the one of the peer, the key belongs to it.
func TestFurtherCertificatesDoNotCount(t *testing.T) {
	dut, peerCert, dial := inFlightDial(t)
	invalid, err := createInvalidCertificate("unit", "org", "DE", "CN")
	require.NoError(t, err)

	assert.Error(t, dut.verifyPeerCertificate([][]byte{invalid.Certificate[0], peerCert.Certificate[0]}, nil))
	assert.False(t, dial.wasSuperseded())
}
