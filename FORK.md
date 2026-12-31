# SukramJ/ship-go — fork notes

This fork exists only to pin fixes for
[go-eebus2mqtt](https://github.com/SukramJ/go-eebus2mqtt) until upstream
carries an equivalent. It is not a development fork; report issues upstream
at [enbility/ship-go](https://github.com/enbility/ship-go).

Branch `eebus2mqtt` = upstream tag `v0.7.0` plus:

| Commit | Subject |
| --- | --- |
| (this branch) | fix(mdns): copy-on-write when updating a known SHIP entry |
| #1 | fix(pairing): connect a device that already waits, accept one of two simultaneous requests |
| (this branch) | fix(hub): always connect trusted services, keep nothing about others |
| (this branch) | fix(hub): take the SKI of a service from its certificate only |
| (this branch) | fix(hub): removing a service ends every entry, dial and connection |
| (this branch) | fix(mdns): limit what is kept about announced services |
| (this branch) | fix(ship): keep the first message of a connection |
| (this branch) | fix(hub): always follow a failed connection attempt with another |
| (this branch) | fix(ship): accept the answer to a message as soon as it is sent |
| (this branch) | fix(ship): wait for "ready" of the other side after an approval |
| (this branch) | fix(ws): close the socket after a write error, report the end at once |
| (this branch) | fix(ship): closing a connection never waits for itself or for the SPINE layer |
| (this branch) | fix(hub): end unused server connections, retire a dial only for the device itself |
| (this branch) | fix(hub): refuse a reported SHIP ID that belongs to another service |
| (this branch) | fix(pairing): a request that cannot be accepted changes nothing |
| (this branch) | fix(mdns): keep services with the same name apart, remove by name |
| (this branch) | fix(hub): one connection attempt per SKI, over all services that announce it |
| (this branch) | fix(mdns): announce nothing during and after the shutdown |

`processShipMdnsEntry` updated the `*api.MdnsEntry` held in `m.entries`
without `m.mux`, while `copyMdnsEntries` (via `RequestMdnsEntries`, e.g.
from `Hub.RegisterRemoteService`) deep-copies the same entry under the
lock — a data race. The fix works on a copy and stores that. Regression test: `mdns/mdns_entry_race_test.go` (run with
`-race`).

A device that connects before its pairing request is accepted waits in the
SHIP hello phase. `OnPairingSuccess` trusted it without approving that
handshake, so it stayed there. And two requests evaluated on two goroutines
could both be accepted; the evaluation is serialised now.

Connections (`hub/hub_connections_limit.go`): `SetMaxConnections` (default
10) no longer applies to trusted services. When all slots are used, another
device takes the slot of the one that has waited longest for trust, from the
address with the most waiting connections, so a new pairing request can
always be shown. The entry of a service that is not trusted is dropped with
its connection, and a delayed pairing state is not delivered after that. A
device that waits for trust does not stop the search for a missing trusted
one.

The SKI in an mDNS announcement only tells where to connect to. A service
paired by the Pairing Service, known by SHIP ID and fingerprint, gets its SKI
from the certificate that matches the fingerprint. `RemoteServiceConnected`
is the first callback that carries it.

`UnregisterRemoteService` (`hub/hub_connections_removal.go`) removes every
entry that matches the identity, also one without a SKI, closes the
connection and ends a dial in progress. The hello phase makes a service
trusted with auto accept only; without it, the connection of a service that
is not trusted ends there.

mDNS (`mdns/mdns_limits.go`): at most 128 SHIP entries, 128 pairing requests
and 16 addresses per entry are kept. SHIP gives no such numbers, they are
chosen. A trusted service is kept in preference to others, through the
optional method `IsMdnsServiceTrusted` of the report interface. Reports to
the hub run one at a time and combine the changes that arrive meanwhile.
The zeroconf module keeps a list of its own, which is not limited.

The websocket delivers messages as soon as a connection handler is created,
and the reply to the own init message can arrive while that is still being
sent. A message that arrived before the first handshake state was set was
lost, and the connection failed or both sides waited for their 10 s timeout. It
waits now until the
start is complete (`start` in `ship/connection_lifecycle.go`).

mDNS reports are ignored while a connection attempt runs. The attempt ends
before it requests the next report, which therefore starts the next attempt;
this also holds for an attempt that became obsolete and for one whose
connection ended at once. One attempt runs per SKI at a time
(`startConnectionAttempt` in `hub/hub_connections_retry.go`).

Messages are handled on the websocket read loop. An approval and an expired
timer send theirs from another goroutine, so the answer can be handled before
the send returns. The state and the timer that belong to the answer are set
first there, or the answer waits until the approval is complete. An approval
is checked before "ready" is sent, no longer after it, and one that comes just
before the connection waits for trust is not lost. The wait for
the reply to a prolongation request, without a waiting time from the other side,
is 66 s; a unit error had made it 66 µs.

An approval completes the hello phase only if the other side has sent "ready"
already (SHIP 13.4.4.1.3). Otherwise the connection enters
`SmeHelloStateReadyListen`, reports that state and waits, `T_hello_init` at
first and longer if the other side asks for it. While a connection waits for
the user, a message, an expired timer and an approval are handled one after the
other (`ship/hello_order.go`); an approval that comes meanwhile returns true
and follows. More than 16 of them meanwhile end the connection. The waiting time of a "ready" is remembered for the reply to a
prolongation request, and one too short for such a request (1 s to 30 s) no
longer ends the connection; below 1 s it still does. A hello message after the hello phase still ends
the connection with error 2, as SHIP 13.4.4.2.3 and TC_SHIP_PROT_005 require,
even if it only crossed our "ready".

A write error closes the socket, and the end of a connection is reported at
once: a read or write error no longer waits for messages that cannot be sent
any more. `CloseConnection` returns also when the socket is closed already or
when the close itself fails. The announcement of the end is sent only while
the socket is open, and a connection that was aborted in the hello phase
closes once, however many messages follow. A SPINE message that cannot be
sent closes the connection in the background, because the caller may hold
locks that the report of the closed connection needs.

The websocket server gives a peer 10 s for the TLS handshake and 10 s for its
request, and closes every connection that is not upgraded. It offers
HTTP/1.1 only. SHIP gives no such times, they are chosen. An incoming
connection ends a dial to the same SKI only when the peer has proven the key
of its certificate (`hub/hub_connections_listener.go`): in TLS 1.2 still
before its handshake completes, as TC_SHIP_CONN_001 requires, in TLS 1.3 with
its request. Only the first certificate a peer sends counts, it is the one
the key belongs to (RFC 5246 7.4.2).

A SHIP ID that a device reports is checked before it is stored
(`Hub.RegisterServiceShipID`, used through an optional interface). If it
belongs to another service, or trust was given for another SHIP ID, the
connection ends with `ErrShipIDMismatch` and is not reported as complete. A
device that comes back with a new certificate under its old SHIP ID is
therefore refused until its old entry is removed. The Pairing Service
replaces the old entry itself.

A pairing request is checked against the known services before the previous
device is removed (`Hub.AcceptPairingRequest`, used through an optional
interface). If it contradicts one of them, nothing changes, the listener goes
on, and the application gets `ServiceAutoTrustFailed`. A request in the 15
minute replacement window is deferred (`api.ErrPairingDeferred`): it is
evaluated when the window ends, and its digest is recorded only when it is
accepted. The listener stops when the window starts. A new request of the
trusted device itself does not report its trust as removed.

mDNS entries are identified by service name and SKI, so another device with
the same name gets an entry of its own; its key in the map has a number, the
`Name` does not. A removal needs only the name. A service that finds the list
full waits, at most 128 do, until a place is free or it is trusted. If
announcements of trusted identities fill the list, they take turns. Of the
pairing requests, the latest ones for this device are kept; many later ones
for it can still replace one. Zeroconf ignores packets above 8972 bytes
(RFC 6762 section 17: 9000 bytes with the IP and UDP headers).

One connection attempt runs per normalised SKI, over all services that
announce it. They take turns: the host name of each first, then the
addresses. An attempt ends after a minute (chosen), and the next one goes on
with the targets that were not tried. A target that does not answer is not
dialled again without the path.

The end of a connection announces the service again. Announcements and the
shutdown of the mDNS manager exclude each other now, and nothing is announced
once the shutdown has begun (`mdns/mdns_shutdown_race_test.go`, run with
`-race`).

Tags: `v0.7.0-sukramj.N`. The module path stays `github.com/enbility/ship-go`;
consumers use a `replace` directive. License: MIT, unchanged (see LICENSE).
