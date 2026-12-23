package run

import (
	"context"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hanzozt/xweb/v3"
	"github.com/hanzozt/zt/v2/common/bindpoints"
	"github.com/stretchr/testify/require"
)

// The controller package's init registers the one bind-point factory; the
// in-process router must not add another, or xweb opens every bind point twice
// and Server.Start panics ("handler for protocol[h2] already exists").
func TestOneBindPointFactory(t *testing.T) {
	err := (&RouterAction{}).RunWithContext(context.Background(), filepath.Join(t.TempDir(), "absent.yaml"))
	require.Error(t, err)
	require.Len(t, xweb.BindPointListenerFactoryRegistry, 1)
	_, ok := xweb.BindPointListenerFactoryRegistry[0].(*bindpoints.BindPointListenerFactory)
	require.True(t, ok)
}

func TestUnifiedControllerAndRouterLifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	var routerStarted, ctrlStarted, routerStopped, ctrlStopped atomic.Bool
	done := make(chan error, 1)

	go func() {
		done <- runUnifiedControllerAndRouter(
			ctx,
			func(c context.Context) error {
				ctrlStarted.Store(true)
				<-c.Done()
				ctrlStopped.Store(true)
				return nil
			},
			func(c context.Context) error {
				routerStarted.Store(true)
				<-c.Done()
				routerStopped.Store(true)
				return nil
			},
		)
	}()

	require.Eventually(t, func() bool {
		return routerStarted.Load() && ctrlStarted.Load()
	}, 2*time.Second, 10*time.Millisecond)

	cancel()
	require.NoError(t, <-done)
	require.True(t, routerStopped.Load())
	require.True(t, ctrlStopped.Load())
}

func TestListenersAccept(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	_, open, _ := net.SplitHostPort(ln.Addr().String())
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	require.NoError(t, listenersAccept(open)(context.Background()))

	require.NoError(t, ln.Close())
	require.Error(t, listenersAccept(open)(context.Background()))
}
