package xgress_edge

import (
	"slices"
	"time"

	"github.com/hanzozt/channel/v4"
	sdkEdge "github.com/hanzozt/sdk-golang/zt/edge"
)

// WatchSDKDrain waits once on the embedding application's preStop signal.
// Admission remains open for old SDKs and for sessions with no other path.
// No circuit, terminator, session or controller state is changed.
func (factory *Factory) WatchSDKDrain(drain, shutdown <-chan struct{}) {
	select {
	case <-shutdown:
		return
	case <-drain:
	}
	t := factory.connectionTracker
	until := time.Now().Add(sdkEdge.AdmissionDrainWindow)
	if !t.drainUntil.CompareAndSwap(nil, &until) {
		return
	}
	// markConnected also checks the deadline after publishing its channel.
	// A concurrent connection can receive a duplicate; the SDK only takes
	// the first hint. Never hold the identity lock across channel operations.
	for entry := range t.states.IterBuffered() {
		st := entry.Val
		st.Lock()
		conns := slices.Clone(st.connections)
		st.Unlock()
		for _, ch := range conns {
			sendSDKDrain(ch)
		}
	}
}

// Only authenticated channels in connectionTracker can receive a hint.
// An overloaded peer keeps the original behavior. Never wait for wire I/O.
func sendSDKDrain(ch channel.Channel) {
	capability := ch.Headers()[sdkEdge.SupportsAdmissionDrainHeader]
	if len(capability) != 1 || capability[0] != 1 || ch.IsClosed() {
		return
	}
	_, _ = ch.TrySend(channel.NewMessage(sdkEdge.ContentTypeAdmissionDrain, nil))
}
