package ship

import (
	"testing"
	"time"

	"github.com/enbility/ship-go/api"
	"github.com/enbility/ship-go/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// refusingProvider knows the reported SHIP ID as the one of another device.
type refusingProvider struct {
	*SafeConnectionTracker
}

func (refusingProvider) RegisterServiceShipID(string, string) error { return api.ErrShipIDMismatch }

func TestAccessMethods_RefusedShipIDEndsTheConnection(t *testing.T) {
	provider := refusingProvider{NewSafeConnectionTracker()}
	writer := &answeringWriter{}
	c := NewConnectionHandler(provider, writer, ShipRoleServer, "local", "ski", "")
	c.setState(model.SmeAccessMethodsRequest, nil)

	c.HandleIncomingWebsocketMessage(accessMethodsMessage("other"))

	state, err := c.ShipHandshakeState()
	assert.Equal(t, model.SmeStateError, state)
	assert.ErrorIs(t, err, api.ErrShipIDMismatch)
	require.Eventually(t, closedOnce(provider.SafeConnectionTracker), time.Second, 5*time.Millisecond)
	assert.Equal(t, 1, writer.count(`"announce"`), "SHIP 13.4.7: the termination is announced")
	for _, update := range provider.GetHandshakeStateUpdates() {
		assert.NotEqual(t, model.SmeStateComplete, update.State.State)
	}
}
