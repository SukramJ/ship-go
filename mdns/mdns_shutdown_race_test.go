package mdns

import (
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/enbility/ship-go/api"
)

// countingProvider counts the announcements it is given, and those after its shutdown.
type countingProvider struct {
	live, late, ids atomic.Int32
	closed          atomic.Bool
}

func (p *countingProvider) Start(api.PairingMode, bool, api.MdnsResolveCB) bool { return true }
func (p *countingProvider) Shutdown()                                           { p.closed.Store(true) }
func (p *countingProvider) AnnounceService(string, string, int, []string) (string, error) {
	if p.closed.Load() {
		p.late.Add(1)
	}
	p.live.Add(1)
	return strconv.Itoa(int(p.ids.Add(1))), nil
}
func (p *countingProvider) UnannounceService(string) error {
	p.live.Add(-1)
	return nil
}

// The end of a connection announces the service again, also while the hub shuts down. That must
// neither use a provider that is gone nor leave an announcement behind. Run with -race.
func TestAnnounceDuringShutdown(t *testing.T) {
	for range 200 {
		provider := &countingProvider{}
		m := &MdnsManager{ski: "ski", identifier: "id", serviceName: "name", port: 4711, mdnsProvider: provider}

		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() { _ = m.AnnounceMdnsEntry() })
		}
		wg.Go(func() { m.SetAutoAccept(true) })
		wg.Go(m.Shutdown)
		wg.Wait()

		if err := m.AnnounceMdnsEntry(); err == nil {
			t.Fatal("announced after the shutdown")
		}
		if live, late := provider.live.Load(), provider.late.Load(); live != 0 || late != 0 {
			t.Fatalf("%d announcements left, %d after the shutdown", live, late)
		}
	}
}
