# Security audit profile

What a security audit of this library starts from. It is the input of the
owner's `security-audit` method, which several repositories share and which is
kept outside this one. The page describes structure, assumptions and decisions.
It never names an open finding. Report a vulnerability of the fork privately
under *Security* in the fork's repository, one of upstream as [SECURITY.md](../../SECURITY.md) says; never in
an issue.

This is the branch `eebus2mqtt`, a fork of enbility/ship-go. This page exists in
the fork only. [FORK.md](../../FORK.md) lists the differences to upstream and
their reasons. The library implements SHIP: WebSocket over TLS, mDNS, trust and
the SHIP Pairing Service. "Entry points" are the places that take bytes from the
network, and an "attacker" is whoever can send them through a consumer. The only
known consumer is [go-eebus2mqtt](https://github.com/SukramJ/go-eebus2mqtt),
through the eebus-go fork; it uses the pairing listener, not the announcer.

## What is worth protecting

1. **The trust decision.** SPINE data reaches the application only from a device
   the user or a valid pairing request made trusted. In the consumer such data
   sets power limits.
2. **The private key and the pairing secret**, handed in by the consumer. The
   key is the identity (SKI, fingerprint); the secret alone is enough to become
   trusted.
3. **Availability**: the trusted device can always connect, and a peer cannot
   stop or exhaust the consumer's process.
4. **The digest history** of accepted pairing requests, which prevents replay.

## Attackers

| Attacker | Has | In scope |
| --- | --- | --- |
| Device on the LAN | reaches the SHIP port with any self-made certificate; sends any mDNS record; sees SKIs, SHIP IDs and pairing requests of others | yes, the reference attacker |
| Device that waits for trust | an open connection in the hello phase | yes |
| Trusted device that misbehaves | the whole handshake, SPINE payloads | yes for crashes, resource use and acting as another device |
| Someone on the path | reads and changes packets, holds no trusted key | yes |
| Local mDNS daemon (avahi) and system bus | every discovered record | no; the records it passes on are untrusted |
| The program that uses the library | configuration, callbacks, storage | no, but a trap in the interface is a result |

## Entry points

| Entry point | Default | Protection | Code |
| --- | --- | --- | --- |
| TLS listener, all interfaces, port from the consumer | on after `Hub.Start` | TLS 1.2 or later, client certificate required, its SKI is recomputed from the key; header timeout 10 s | `startWebsocketServer`, `verifyPeerCertificate` in `hub/hub_connections_server.go`; `cert/cert.go` |
| WebSocket upgrade | on | `admitConnection`: 10 connections (`SetMaxConnections`), trusted devices always; sub protocol `ship`; any `Origin` is accepted | `ServeHTTP` in `hub/hub_connections_server.go`, `hub/hub_connections_limit.go` |
| WebSocket frames, both directions | on | binary messages only, `MaxMessageSize` 100 KiB, ping and pong, write deadline and queue length, `recover` in both pumps | `ws/websocket.go`, `ws/types.go` |
| SHIP control and close messages | on | state machine, handshake timers, `maxHelloEvents` | `handleShipMessage`, `handleState` in `ship/handshake.go`; `ship/hs_*.go`, `ship/hello_order.go` |
| SPINE payload | after the PIN phase | passed on in data exchange states only, not interpreted | `HandleIncomingWebsocketMessage` in `ship/connection_messaging.go` |
| EEBUS JSON conversion | on | message size | `JsonFromEEBUSJson` in `ship/helper.go` |
| mDNS `_ship._tcp` records | on | mandatory keys, no duplicate keys, 128 entries, 16 addresses each; a record only says where to connect to | `parseTxt` in `mdns/helper.go`, `processShipMdnsEntry` in `mdns/mdns.go`, `mdns/mdns_limits.go` |
| mDNS `_shippairing._tcp` records | off; on in the modes `Listener` and `Both` | strict field check, HMAC-SHA256 with the 16 byte secret, own SHIP ID and fingerprint, digest history, one request at a time | `processShipPairingMdnsEntry` in `mdns/mdns.go`, `handlePairingRequest` in `pairing/listener.go`, `pairing/hmac.go` |
| Approval by the user | the application decides | `RegisterRemoteService` makes a device trusted; `SetAutoAccept` is off | `hub/hub_pairing.go`, `HandleShipHandshakeStateUpdate` in `hub/hub_shipconnection.go` |
| Digest history from the consumer's storage | required for `Listener` and `Both` | index check on load | `loadFromPersistence` in `pairing/ring_buffer.go` |

## Outbound connections

| To | Trust | Code |
| --- | --- | --- |
| Trusted device, at the host, addresses, port and path it announces, or the IPv4 address set by the consumer; the proxy of the environment applies | SKI and/or fingerprint of the trusted entry, checked during the TLS handshake; without either every certificate is rejected | `createWebSocketDialer`, `validateRemoteCertificate` in `hub/hub_connections_client.go` |
| mDNS multicast, or avahi over D-Bus | none by protocol | `mdns/zeroconf.go`, `mdns/avahi.go` |

## Expected from libraries

| Module | Expectation |
| --- | --- |
| Go standard library | `crypto/tls` proves possession of the presented key; `encoding/json` limits nesting |
| gorilla/websocket | enforces the read limit; masking, fragments and control frames cannot panic |
| enbility/zeroconf, miekg/dns | a malformed packet is dropped; their own list of services is outside the limits here (FORK.md) |
| enbility/go-avahi, godbus | records arrive complete and unchanged |
| go-ordered-json | converts outgoing messages only |

## Expected by consumers

From the profile of go-eebus2mqtt; an audit here confirms or rejects each.

- No SPINE data from an untrusted SKI.
- Frame sizes, handshake time and open connections are limited.
- A peer cannot panic the process.

What a consumer must do itself:

- Store the private key, the pairing secret and the list of trusted devices, and
  protect them. The library keeps them in memory only.
- Store the digest history durably (`RingBufferPersistence`).
- Leave `SetAutoAccept` off, and answer `AllowWaitingForTrust` with true only
  while a user can decide. It lets a device wait, it does not trust it.
- Treat names, SHIP IDs and other mDNS or handshake values as foreign text when
  showing or logging them, and SPINE payloads as unchecked bytes.
- Treat logs as confidential at trace level: they contain whole messages.
  Treat the QR text as a secret: with the Pairing Service it holds the secret.
- Drop the stored trust on `ServiceAutoTrustRemoved`.

## Checks that already run

`.github/workflows/fork.yml` builds, vets and runs the tests with the race
detector on pushes and pull requests to `eebus2mqtt`. Upstream's two workflows
start on pushes to `dev` and `main` and on pull requests, one also every night;
the deadlock and stress tests are run by hand (`Makefile`).

| Check | Covers | Does not cover |
| --- | --- | --- |
| Unit, race, deadlock and stress tests (`make test-ci`) | state machine, registry, timers, limits | hostile peers beyond the written cases |
| golangci-lint with gosec, separate gosec run | data flow in Go; both report without failing the workflow | protocol logic |
| Fuzz tests, CodeQL, govulncheck, workflow lint | none in this repository | |
| go-eebus2mqtt's pipeline and `internal/conformance` | its use of the library, SHIP and pairing test cases | the announcer, avahi |

## Accepted by decision

| Decision | Where it is recorded |
| --- | --- |
| No certificate chain is verified; the SKI and the fingerprint are the identity | `SECURITY.md`, `createWebSocketDialer` |
| SHA-1 for the SKI and the CBC cipher suite, because SHIP requires them | `cert/cert.go` |
| An expired certificate is logged, not rejected | `LogCertificateExpiration` in `cert/cert_expiration.go` |
| Only the PIN state "none" is supported | `analysis-docs/detailed-analysis/SPEC_DEVIATIONS.md` |
| SPINE data flows before the SHIP ID is confirmed; the key is verified by then | `SetupRemoteService` in `api/hub.go`, `ship/hs_access.go` |
| A valid pairing request is trusted without the user and replaces the device paired that way before, except within its 15 minute window | `handlePairingRequest` in `pairing/listener.go`, `OnPairingSuccess` in `hub/hub_pairing.go` |
| Trusted devices are admitted beyond the connection limit; a waiting device can lose its slot to a new one | `FORK.md`, `admitConnection` |
| The mDNS limits are chosen, SHIP gives none; the list inside the zeroconf module is not limited | `FORK.md` |
| TLS records can be larger than the 1024 bytes SHIP asks for | `SPEC_DEVIATIONS.md` |

## Slices

The topic letters are those of the method's catalogue: A authentication, B
authorization, D trust in the network position, E parsers, F injection, H
outbound, I secrets, J concurrency, K supply chain. File names stand for the
file without its tests.

| # | Slice | Files | Topics | Last audit |
| --- | --- | --- | --- | --- |
| 1 | Listener, admission and trust registry | `cert/`, `ws/`, `util/`, `logging/`; in `hub/`: `hub.go`, `hub_connections.go`, `hub_connections_server.go`, `hub_connections_limit.go`, `hub_connections_registry.go`, `hub_connections_removal.go`, `hub_shipconnection.go`, `error_classification.go`; in `api/`: `hub.go`, `servicedetails.go`, `service_identity.go`, `connectionstate.go`, `errors.go`, `types.go`, `websocket.go`, `remoteservice.go` | A, B, D, E, J | 2026-12-31 (`4fcf398`) |
| 2 | mDNS and outgoing connections | `mdns/`; in `hub/`: `hub_mdns.go`, `hub_connections_client.go`, `hub_connections_retry.go`, `hub_connections_timers.go`, `hub_connections_dialstate.go`; in `api/`: `mdns.go`, `remotemdnsservice.go` | D, E, F, H, J | 2026-12-31 (`4fcf398`) |
| 3 | SHIP messages and handshake | `ship/`, `model/`, `api/shipconnection.go` | A, B, E, J | 2026-12-31 (`4fcf398`) |
| 4 | Pairing Service and user decisions | `pairing/`; in `hub/`: `hub_pairing.go`, `addcu_replacement_tracker.go`, `announcement_lifetime_tracker.go`, `test_ringbuffer_persistence.go`; in `api/`: `shippairing.go`, `pairing_config.go` | A, B, E, I, J | 2026-12-31 (`4fcf398`) |
| 5 | Delivery | `.github/`, `.golangci.yml`, `Makefile`, `patch/`, `go.mod`, `go.sum` | K | 2026-12-31 (`4fcf398`) |


In no slice: `mocks/` (generated), `internal/testing/`, `integration/` and
`tests/` (used by tests only), `examples/` (programs no consumer imports),
`docs/` and `analysis-docs/` (text).
