package run

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hanzozt/xweb/v3"
	"github.com/hanzozt/zt/v2/common/bindpoints"
	"github.com/stretchr/testify/require"
)

// The controller package's init registers the one bind-point factory. Any
// other writer adds a second one, xweb opens every bind point twice, and
// Server.Start panics ("handler for protocol[h2] already exists"). Linking the
// controller and router into one binary must leave exactly that one entry, and
// controller.go must be the only source that writes the registry.
func TestOneBindPointFactory(t *testing.T) {
	require.Len(t, xweb.BindPointListenerFactoryRegistry, 1)
	_, ok := xweb.BindPointListenerFactoryRegistry[0].(*bindpoints.BindPointListenerFactory)
	require.True(t, ok)

	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	var writers []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(src), "BindPointListenerFactoryRegistry =") {
			rel, _ := filepath.Rel(root, path)
			writers = append(writers, rel)
		}
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, []string{filepath.Join("controller", "controller.go")}, writers)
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
