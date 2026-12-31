package hub

import (
	"cmp"
	"net"
	"slices"
	"sort"
	"strings"

	"github.com/enbility/ship-go/api"
	"github.com/enbility/ship-go/cert"
	"github.com/enbility/ship-go/logging"
	"github.com/enbility/ship-go/util"
)

var _ api.MdnsReportInterface = (*Hub)(nil)

// Process reported mDNS services
func (h *Hub) ReportMdnsEntries(entries map[string]*api.MdnsEntry, newEntries bool) {
	// Clean up connection attempts for SKIs that are no longer in mDNS
	h.cleanupRemovedMdnsEntries(entries)

	var mdnsEntries []*api.MdnsEntry

	// Anyone can announce any SKI, in any spelling. There is one connection attempt per SKI, it
	// tries all services that announce it.
	entriesBySKI := make(map[string][]*api.MdnsEntry)
	for _, entry := range entries {
		mdnsEntries = append(mdnsEntries, entry)

		ski := util.NormalizeSKI(entry.Ski)
		entriesBySKI[ski] = append(entriesBySKI[ski], entry)
	}

	for ski, sameSKI := range entriesBySKI {
		h.connectToAnnounced(ski, sameSKI)
	}

	sort.Slice(mdnsEntries, func(i, j int) bool {
		item1 := mdnsEntries[i]
		item2 := mdnsEntries[j]
		a := strings.ToLower(item1.Brand + item1.Model + item1.Ski)
		b := strings.ToLower(item2.Brand + item2.Model + item2.Ski)
		return a < b
	})

	if newEntries {
		h.muxMdns.Lock()
		h.knownMdnsEntries = mdnsEntries
		h.muxMdns.Unlock()
	}

	var remoteServices []api.RemoteMdnsService

	for _, entry := range entries {
		remoteService := api.RemoteMdnsService{
			Name:       entry.Name,
			Ski:        entry.Ski,
			ShipID:     entry.Identifier,
			Brand:      entry.Brand,
			Type:       entry.Type,
			Model:      entry.Model,
			Serial:     entry.Serial,
			Categories: entry.Categories,
			Addresses:  entry.Addresses,
		}

		remoteServices = append(remoteServices, remoteService)
	}

	h.hubReader.VisibleRemoteMdnsServicesUpdated(remoteServices)
}

// connectToAnnounced starts a connection attempt to the service with this SKI, if it is trusted
// and not connected. The entries are all announcements that have the SKI.
func (h *Hub) connectToAnnounced(ski string, entries []*api.MdnsEntry) {
	if !cert.IsSkiFormatValid(ski) {
		return
	}

	// check if this ski is already connected
	if h.isSkiConnected(ski) {
		return
	}

	// Check if the remote service is paired or queued for connection
	service := h.ServiceForIdentifier(ski, "")
	if service != nil {
		if !h.IsRemoteServiceForSKIPaired(ski) && service.Trusted() {
			return
		}
	} else {
		service = h.serviceForAnnouncements(ski, entries)
		if service == nil {
			return
		}
	}

	service.SetAutoAccept(slices.ContainsFunc(entries, func(entry *api.MdnsEntry) bool { return entry.Register }))

	// patch the addresses list if an IPv4 address was provided
	if service.IPv4() != "" {
		if ip := net.ParseIP(service.IPv4()); ip != nil {
			for _, entry := range entries {
				entry.Addresses = []net.IP{ip}
			}
		}
	}

	// The order has to be the same in every report, see nextConnectionTarget
	copies := make([]*api.MdnsEntry, 0, len(entries))
	for _, entry := range entries {
		copyEntry := *entry
		copies = append(copies, &copyEntry)
	}
	slices.SortFunc(copies, func(a, b *api.MdnsEntry) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Host, b.Host), cmp.Compare(a.Port, b.Port))
	})
	h.coordinateConnectionInitations(ski, copies...)
}

// serviceForAnnouncements is serviceForAnnouncement for all entries with this SKI
func (h *Hub) serviceForAnnouncements(ski string, entries []*api.MdnsEntry) *api.ServiceDetails {
	for _, entry := range entries {
		if service := h.serviceForAnnouncement(ski, entry); service != nil {
			return service
		}
	}
	return nil
}

// serviceForAnnouncement returns the service an mDNS entry belongs to: the one with the announced
// SKI, or a trusted one with the announced SHIP ID whose SKI is not known yet.
//
// The latter is a devA's view after SHIP Pairing: it has the fingerprint and the SHIP ID, and
// the fingerprint is not announced via mDNS. Anyone can announce that SHIP ID, so the announced
// SKI only tells where to connect to. The service learns its SKI from the certificate that
// matches the fingerprint, on an incoming or an outgoing connection.
func (h *Hub) serviceForAnnouncement(ski string, entry *api.MdnsEntry) *api.ServiceDetails {
	if service := h.ServiceForIdentifier(ski, ""); service != nil {
		return service
	}

	if len(entry.Identifier) == 0 {
		return nil
	}

	service := h.serviceForTrustedShipID(entry.Identifier)
	if service == nil || len(service.SKI()) != 0 || !cert.IsFingerprintFormatValid(service.Fingerprint()) {
		return nil
	}

	return service
}

// IsMdnsServiceTrusted returns if an announced service claims to be a trusted one. The mDNS
// manager uses it to keep its entry in preference to others; it does not prove an identity.
func (h *Hub) IsMdnsServiceTrusted(ski, shipID string) bool {
	return h.isServiceTrusted(ski, "") || (shipID != "" && h.serviceForTrustedShipID(shipID) != nil)
}

// cleanupRemovedMdnsEntries cancels connection attempts for SKIs no longer visible in mDNS
func (h *Hub) cleanupRemovedMdnsEntries(currentEntries map[string]*api.MdnsEntry) {
	h.muxMdns.Lock()
	previousEntries := h.knownMdnsEntries
	h.muxMdns.Unlock()

	// Create a set of current SKIs for efficient lookup
	currentSKIs := make(map[string]bool)
	for _, entry := range currentEntries {
		currentSKIs[util.NormalizeSKI(entry.Ski)] = true
	}

	// Check each previous entry to see if it's still present
	for _, prevEntry := range previousEntries {
		ski := util.NormalizeSKI(prevEntry.Ski)
		if !currentSKIs[ski] {
			// SKI is no longer in mDNS - cancel connection attempts immediately
			logging.Log().Debugf("hub: cleaning up connection attempts for SKI %s (no longer in mDNS)", ski)
			for _, key := range []string{ski, prevEntry.Ski} {
				h.cancelConnectionDelayTimer(key)
				h.removeConnectionAttemptCounter(key)
			}
		}
	}
}
