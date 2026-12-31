package mdns

import (
	"fmt"
	"net"
	"slices"

	"github.com/enbility/ship-go/api"
	"github.com/enbility/ship-go/util"
)

// Any device on the network can announce services, so what is kept about them is limited.
// SHIP defines no such limits. The values are chosen: far more than an installation has, and
// small enough that copying all entries for a report stays cheap.
const (
	// maxMdnsEntries limits the _ship._tcp entries and, separately, the _shippairing._tcp entries
	maxMdnsEntries = 128

	// maxMdnsAddresses limits the addresses kept per _ship._tcp entry
	maxMdnsAddresses = 16
)

// trustedServiceProvider is implemented by a report interface that knows which services are
// trusted. The entry of a trusted service is kept in preference to others.
type trustedServiceProvider interface {
	IsMdnsServiceTrusted(ski, shipID string) bool
}

// storeResult tells what storeMdnsEntry did
type storeResult string

const (
	entryUnchanged storeResult = "unchanged"
	entryNew       storeResult = "new"
	entryUpdated   storeResult = "update"
	entryWaiting   storeResult = "waiting"
)

// storeMdnsEntry stores what was announced. A service is identified by its name and its SKI:
// anyone can use the name of another service.
//
// If the list is full, a trusted service takes the place of one that is not. Other services wait
// until a place is free: the provider does not report a service again while it stays the same.
func (m *MdnsManager) storeMdnsEntry(announced *api.MdnsEntry) storeResult {
	m.mux.Lock()
	if key, known := m.entryKey(announced); known {
		defer m.mux.Unlock()
		// copy-on-write, copyMdnsEntries and others may use the stored entry
		merged, changed := mergeMdnsEntry(m.entries[key], announced)
		if !changed {
			return entryUnchanged
		}
		m.entries[key] = merged
		return entryUpdated
	}
	if i := slices.IndexFunc(m.waitingEntries, func(e *api.MdnsEntry) bool { return sameService(e, announced) }); i >= 0 {
		announced, _ = mergeMdnsEntry(m.waitingEntries[i], announced)
		m.waitingEntries = slices.Delete(m.waitingEntries, i, i+1)
	}
	if len(m.entries) < maxMdnsEntries {
		defer m.mux.Unlock()
		m.insertEntry(announced)
		return entryNew
	}
	m.mux.Unlock()

	claims := m.trustedClaims(announced)

	m.mux.Lock()
	defer m.mux.Unlock()
	if !m.placeEntry(announced, claims) {
		return entryWaiting
	}
	return entryNew
}

// admitWaitingEntries gives places to waiting services: the free ones, and for a trusted service
// also the place of another one, see placeEntry. Returns if there was a change.
func (m *MdnsManager) admitWaitingEntries() bool {
	m.mux.Lock()
	waiting := len(m.waitingEntries)
	m.mux.Unlock()
	if waiting == 0 {
		return false
	}

	claims := m.trustedClaims()

	m.mux.Lock()
	defer m.mux.Unlock()
	candidates := slices.Clone(m.waitingEntries)
	// trusted ones first
	slices.SortStableFunc(candidates, func(a, b *api.MdnsEntry) int {
		switch trustedA, trustedB := claims[claimOf(a)] != "", claims[claimOf(b)] != ""; {
		case trustedA == trustedB:
			return 0
		case trustedA:
			return -1
		default:
			return 1
		}
	})

	changed := false
	for _, candidate := range candidates {
		if len(m.entries) >= maxMdnsEntries && claims[claimOf(candidate)] == "" {
			break
		}
		i := slices.Index(m.waitingEntries, candidate)
		if i < 0 {
			continue
		}
		m.waitingEntries = slices.Delete(m.waitingEntries, i, i+1)
		changed = m.placeEntry(candidate, claims) || changed
	}
	return changed
}

// claim is what a service announces about its identity
type claim struct{ ski, shipID string }

func claimOf(entry *api.MdnsEntry) claim { return claim{entry.Ski, entry.Identifier} }

// trustedClaims returns the known services, and the given ones, that claim to be a trusted one,
// with the identity they claim. It must be called without m.mux: the hub takes its own locks.
func (m *MdnsManager) trustedClaims(more ...*api.MdnsEntry) map[claim]string {
	provider, ok := m.reportInterface().(trustedServiceProvider)
	if !ok {
		return nil
	}

	m.mux.Lock()
	for _, entry := range m.entries {
		more = append(more, entry)
	}
	more = append(more, m.waitingEntries...)
	m.mux.Unlock()

	claims := make(map[claim]string)
	for _, entry := range more {
		c := claimOf(entry)
		switch {
		case provider.IsMdnsServiceTrusted(c.ski, ""):
			claims[c] = "ski " + util.NormalizeSKI(c.ski)
		case provider.IsMdnsServiceTrusted(c.ski, c.shipID):
			claims[c] = "id " + c.shipID
		}
	}
	return claims
}

// placeEntry adds the entry if there is a place for it, otherwise it has to wait. A trusted
// service takes the place of the oldest one that is not trusted. If there is none, it takes the
// one of the oldest service that claims the same identity as most others: only copies can fill the
// list then, and nothing tells which one is genuine. So each gets its turn, see runReports.
//
// It has to be called with m.mux held.
func (m *MdnsManager) placeEntry(entry *api.MdnsEntry, claims map[claim]string) bool {
	if len(m.entries) >= maxMdnsEntries {
		identity := claims[claimOf(entry)]
		if identity == "" {
			m.waitEntry(entry, claims)
			return false
		}

		count := map[string]int{identity: 1}
		for _, existing := range m.entries {
			count[claims[claimOf(existing)]]++
		}
		victim := "" // the entries that are not trusted
		if count[victim] == 0 {
			victim = identity
			for other, n := range count {
				if n > count[victim] {
					victim = other
				}
			}
		}
		i := slices.IndexFunc(m.entryOrder, func(key string) bool {
			existing := m.entries[key]
			return existing != nil && claims[claimOf(existing)] == victim
		})
		if i < 0 {
			m.waitEntry(entry, claims)
			return false
		}
		replaced := m.entries[m.entryOrder[i]]
		m.deleteEntry(m.entryOrder[i])
		m.waitEntry(replaced, claims)
	}

	m.insertEntry(entry)
	return true
}

// waitEntry adds the entry to those that wait. If there are too many, the oldest one that is not
// trusted is forgotten. It has to be called with m.mux held.
func (m *MdnsManager) waitEntry(entry *api.MdnsEntry, claims map[claim]string) {
	m.waitingEntries = append(m.waitingEntries, entry)
	if len(m.waitingEntries) <= maxMdnsEntries {
		return
	}
	oldest := max(0, slices.IndexFunc(m.waitingEntries, func(e *api.MdnsEntry) bool { return claims[claimOf(e)] == "" }))
	m.waitingEntries = slices.Delete(m.waitingEntries, oldest, oldest+1)
}

func sameService(a, b *api.MdnsEntry) bool {
	return a.Name == b.Name && util.NormalizeSKI(a.Ski) == util.NormalizeSKI(b.Ski)
}

// entryKey returns the key of the entry of this service and if it exists. The key is the name of
// the service, with a number if another service has the same name. It has to be called with m.mux
// held.
func (m *MdnsManager) entryKey(entry *api.MdnsEntry) (string, bool) {
	for key, existing := range m.entries {
		if sameService(existing, entry) {
			return key, true
		}
	}

	key := entry.Name
	for i := 2; m.entries[key] != nil; i++ {
		key = fmt.Sprintf("%s #%d", entry.Name, i)
	}
	return key, false
}

// insertEntry has to be called with m.mux held
func (m *MdnsManager) insertEntry(entry *api.MdnsEntry) {
	key, known := m.entryKey(entry)
	m.entries[key] = entry
	if !known {
		m.entryOrder = append(m.entryOrder, key)
	}
}

// deleteEntry has to be called with m.mux held
func (m *MdnsManager) deleteEntry(key string) {
	delete(m.entries, key)
	m.entryOrder = slices.DeleteFunc(m.entryOrder, func(k string) bool { return k == key })
}

// mergeMdnsEntry returns the known entry with what is announced now, and if that is a change.
// Addresses are added, as avahi sends an item for each network address.
func mergeMdnsEntry(known, announced *api.MdnsEntry) (*api.MdnsEntry, bool) {
	merged := *announced
	merged.Ski = known.Ski
	merged.Addresses = slices.Clone(known.Addresses)
	for _, address := range announced.Addresses {
		if !slices.ContainsFunc(merged.Addresses, address.Equal) {
			merged.Addresses = append(merged.Addresses, address)
		}
	}

	changed := known.Brand != merged.Brand || known.Type != merged.Type || known.Model != merged.Model ||
		known.Serial != merged.Serial || known.Identifier != merged.Identifier ||
		known.Path != merged.Path || known.Register != merged.Register ||
		known.Host != merged.Host || known.Port != merged.Port ||
		!slices.Equal(known.Categories, merged.Categories) ||
		len(merged.Addresses) != len(known.Addresses)
	merged.Addresses = newestAddresses(merged.Addresses)
	return &merged, changed
}

// newestAddresses drops the oldest addresses beyond the limit; new ones are appended.
func newestAddresses(addresses []net.IP) []net.IP {
	if excess := len(addresses) - maxMdnsAddresses; excess > 0 {
		return addresses[excess:]
	}
	return addresses
}

// reportMdnsEntries passes the current entries to the report interface, in the background and
// one report at a time. Changes, and requests, that arrive during a report are combined.
func (m *MdnsManager) reportMdnsEntries(newEntries bool) {
	m.muxReport.Lock()
	defer m.muxReport.Unlock()

	if newEntries {
		m.reportChanged = true
	} else {
		m.reportRequested = true
	}
	if m.reportRunning {
		return
	}
	m.reportRunning = true
	go m.runReports()
}

func (m *MdnsManager) runReports() {
	for {
		m.muxReport.Lock()
		report, newEntries := m.report, m.reportChanged
		switch {
		case report == nil || (!m.reportChanged && !m.reportRequested):
			m.reportRunning, m.reportChanged, m.reportRequested = false, false, false
			m.muxReport.Unlock()
			return
		case newEntries:
			m.reportChanged = false
		default:
			m.reportRequested = false
		}
		m.muxReport.Unlock()

		// A request follows when a service becomes trusted, and after a failed connection attempt.
		// A waiting service may get a place now.
		if !newEntries && m.admitWaitingEntries() {
			newEntries = true
		}

		report.ReportMdnsEntries(m.copyMdnsEntries(), newEntries)
	}
}
