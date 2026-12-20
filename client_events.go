package steam

import (
	"context"

	"github.com/Philipp15b/go-steam/v3/netutil"
)

// When this event is emitted by the Client, the connection is automatically closed.
// This may be caused by a network error, for example.
type FatalErrorEvent error

// ConnectedEventTCP is emitted by the Client when TCP connection
// is established.
//
// Deprecated: TCP should no longer be used.
type ConnectedEventTCP struct {
	Ctx context.Context // Context used for [Client.Connect]/[Client.ConnectTo]/[Client.ConnectToBind].
}

type ConnectedEvent struct {
	// Context used in [Client.ConnectWebSocket]/[Client.ConnectToWebSocket].
	//
	// This context is NOT available during TCP connections due to
	// limitations.
	// See [ConnectedEventTCP].
	Ctx context.Context
}

type DisconnectedEvent struct {
	OnLoginFlow bool // True if the disconnect was caused by the login flow.
}

// A list of connection manager addresses to connect to in the future.
// You should always save them and then select one of these
// instead of the builtin ones for the next connection.
type ClientCMListEvent struct {
	Addresses []*netutil.PortAddr
}
