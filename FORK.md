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

Tags: `v0.7.0-sukramj.N`. The module path stays `github.com/enbility/ship-go`;
consumers use a `replace` directive. License: MIT, unchanged (see LICENSE).
