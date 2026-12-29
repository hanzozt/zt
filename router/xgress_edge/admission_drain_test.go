package xgress_edge

import (
	"bytes"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hanzozt/channel/v4"
	"github.com/hanzozt/sdk-golang/zt/edge"
	"github.com/hanzozt/sdk-golang/zt/edge/network"
	cmap "github.com/orcaman/concurrent-map/v2"
)

type admissionPeer struct {
	channel.Channel
	hello        []byte
	closed, full bool
	sends        atomic.Int32
	deliver      func(*channel.Message)
}

func (p *admissionPeer) Headers() map[int32][]byte {
	return map[int32][]byte{edge.SupportsAdmissionDrainHeader: p.hello}
}
func (p *admissionPeer) IsClosed() bool { return p.closed }
func (p *admissionPeer) TrySend(s channel.Sendable) (bool, error) {
	p.sends.Add(1)
	if p.full {
		return false, nil
	}
	if p.deliver != nil {
		p.deliver(s.Msg())
	}
	return true, nil
}

type admissionBinding struct {
	channel.Binding
	handler channel.ReceiveHandlerF
}

func (b *admissionBinding) AddReceiveHandlerF(typ int32, h channel.ReceiveHandlerF) {
	if typ == edge.ContentTypeAdmissionDrain {
		b.handler = h
	}
}
func (*admissionBinding) GetChannel() channel.Channel                        { return nil }
func (*admissionBinding) AddCloseHandler(channel.CloseHandler)               {}
func (*admissionBinding) AddTypedReceiveHandler(channel.TypedReceiveHandler) {}

func TestSDKDrainHint(t *testing.T) {
	f := &Factory{connectionTracker: &connectionTracker{states: cmap.New[*identityState]()}}
	attach := func(p *admissionPeer) { f.connectionTracker.markConnected("test", p) }
	sdk := network.NewEdgeConnFactory("r1", "r1", nil)
	binding := new(admissionBinding)
	if err := sdk.BindChannel(binding); err != nil || binding.handler == nil {
		t.Fatal("no SDK handler", err)
	}
	peer := &admissionPeer{hello: []byte{1}, deliver: func(m *channel.Message) {
		wire, err := channel.MarshalV2(m)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := channel.ReadV2(bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		binding.handler(decoded, nil)
	}}
	old := &admissionPeer{}
	unknown := &admissionPeer{hello: []byte{2}}
	dead := &admissionPeer{hello: []byte{1}, closed: true}
	full := &admissionPeer{hello: []byte{1}, full: true}
	for _, ch := range []*admissionPeer{peer, old, unknown, dead, full} {
		attach(ch)
	}
	shutdown := make(chan struct{})
	close(shutdown)
	f.WatchSDKDrain(nil, shutdown)
	if peer.sends.Load() != 0 {
		t.Fatal("normal shutdown sent a hint")
	}
	signal := make(chan struct{})
	close(signal)
	f.WatchSDKDrain(signal, nil)
	f.WatchSDKDrain(signal, nil)
	if peer.sends.Load() != 1 || !sdk.(interface{ AdmissionDraining() bool }).AdmissionDraining() {
		t.Fatal("hint did not reach the SDK selector")
	}
	if old.sends.Load() != 0 || unknown.sends.Load() != 0 || dead.sends.Load() != 0 || full.sends.Load() != 1 {
		t.Fatal("unexpected send or retry")
	}
	late := &admissionPeer{hello: []byte{1}}
	attach(late)
	if late.sends.Load() != 1 {
		t.Fatal("late join missed hint")
	}
	past := time.Now().Add(-time.Second)
	f.connectionTracker.drainUntil.Store(&past)
	expired := &admissionPeer{hello: []byte{1}}
	attach(expired)
	if expired.sends.Load() != 0 {
		t.Fatal("expired hint broadcast")
	}
}

func TestSDKDrainConcurrentAdmission(t *testing.T) {
	f := &Factory{connectionTracker: &connectionTracker{states: cmap.New[*identityState]()}}
	var wg sync.WaitGroup
	signal := make(chan struct{})
	peers := make([]admissionPeer, 32)
	for i := range peers {
		p := &peers[i]
		p.hello = []byte{1}
		wg.Add(1)
		go func() { defer wg.Done(); <-signal; f.connectionTracker.markConnected("test", p) }()
	}
	close(signal)
	f.WatchSDKDrain(signal, nil)
	wg.Wait()
	for i := range peers {
		if count := peers[i].sends.Load(); count < 1 || count > 2 {
			t.Fatalf("admission %d got %d hints", i, count)
		}
	}
}
