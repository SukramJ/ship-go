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

`processShipMdnsEntry` updated the `*api.MdnsEntry` held in `m.entries`
without `m.mux`, while `copyMdnsEntries` (via `RequestMdnsEntries`, e.g.
from `Hub.RegisterRemoteService`) deep-copies the same entry under the
lock — a data race. The fix works on a copy and stores it with
`setMdnsEntry`. Regression test: `mdns/mdns_entry_race_test.go` (run with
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

Tags: `v0.7.0-sukramj.N`. The module path stays `github.com/enbility/ship-go`;
consumers use a `replace` directive. License: MIT, unchanged (see LICENSE).
