package run

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hanzozt/xweb/v3"
	"github.com/hanzozt/zt/v2/common/bindpoints"
	"github.com/stretchr/testify/require"
)

func TestEnsureRouterBindPointFactoryPreservesControllerFactory(t *testing.T) {
	orig := append([]xweb.BindPointListenerFactory(nil), xweb.BindPointListenerFactoryRegistry...)
	defer func() { xweb.BindPointListenerFactoryRegistry = orig }()

	xweb.BindPointListenerFactoryRegistry = []xweb.BindPointListenerFactory{
		&bindpoints.BindPointListenerFactory{},
	}

	ensureRouterBindPointFactory()
	ensureRouterBindPointFactory() // idempotent

	require.Len(t, xweb.BindPointListenerFactoryRegistry, 2)
	_, hasCtrl := xweb.BindPointListenerFactoryRegistry[0].(*bindpoints.BindPointListenerFactory)
	_, hasRouter := xweb.BindPointListenerFactoryRegistry[1].(*bindpoints.LegacyBindPointListenerFactory)
	require.True(t, hasCtrl, "controller BindPointListenerFactory must be preserved")
	require.True(t, hasRouter, "router LegacyBindPointListenerFactory must be registered")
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
