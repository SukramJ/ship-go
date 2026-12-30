package mdns

import (
	"net"

	"github.com/enbility/ship-go/api"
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

// addMdnsEntry stores the entry of a service that is not known yet. If the list is full, only
// a trusted service is added, in place of one that is not. Returns false if it was not added.
func (m *MdnsManager) addMdnsEntry(serviceName string, entry *api.MdnsEntry) bool {
	trustedServices, _ := m.reportInterface().(trustedServiceProvider)
	isTrusted := func(e *api.MdnsEntry) bool {
		return trustedServices != nil && trustedServices.IsMdnsServiceTrusted(e.Ski, e.Identifier)
	}

	m.mux.Lock()
	defer m.mux.Unlock()

	if len(m.entries) >= maxMdnsEntries {
		if !isTrusted(entry) {
			return false
		}
		replaced := false
		for name, existing := range m.entries {
			if !isTrusted(existing) {
				delete(m.entries, name)
				replaced = true
				break
			}
		}
		if !replaced {
			return false
		}
	}

	m.entries[serviceName] = entry
	return true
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

		report.ReportMdnsEntries(m.copyMdnsEntries(), newEntries)
	}
}
