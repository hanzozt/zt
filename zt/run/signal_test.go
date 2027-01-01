package run

import (
	"context"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestLifecycleContextDisableSignalHandler(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SIGTERM delivery is not supported on Windows")
	}

	// Simulate an embedding host (e.g. PID 1) that owns SIGTERM and drives
	// multi-stage drain before cancelling the child context.
	hostSig := make(chan os.Signal, 1)
	signal.Notify(hostSig, syscall.SIGTERM)
	defer signal.Stop(hostSig)

	proc, err := os.FindProcess(os.Getpid())
	require.NoError(t, err)

	t.Run("ignores SIGTERM until parent context cancels", func(t *testing.T) {
		parent, parentCancel := context.WithCancel(context.Background())
		defer parentCancel()

		sigCtx, stop := (&Options{DisableSignalHandler: true}).lifecycleContext(parent)
		defer stop()

		require.NoError(t, proc.Signal(syscall.SIGTERM))

		select {
		case got := <-hostSig:
			require.Equal(t, syscall.SIGTERM, got)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for SIGTERM delivery to host handler")
		}

		select {
		case <-sigCtx.Done():
			t.Fatalf("sigCtx cancelled on SIGTERM despite DisableSignalHandler=true: %v", sigCtx.Err())
		case <-time.After(50 * time.Millisecond):
		}
		require.NoError(t, sigCtx.Err())

		parentCancel()
		select {
		case <-sigCtx.Done():
		case <-time.After(2 * time.Second):
			t.Fatal("sigCtx did not cancel after parent context cancelled")
		}
		require.ErrorIs(t, sigCtx.Err(), context.Canceled)
	})

	t.Run("default traps SIGTERM independently of parent context", func(t *testing.T) {
		parent, parentCancel := context.WithCancel(context.Background())
		defer parentCancel()

		sigCtx, stop := (&Options{}).lifecycleContext(parent)
		defer stop()

		require.NoError(t, proc.Signal(syscall.SIGTERM))

		select {
		case got := <-hostSig:
			require.Equal(t, syscall.SIGTERM, got)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for SIGTERM delivery to host handler")
		}

		select {
		case <-sigCtx.Done():
		case <-time.After(2 * time.Second):
			t.Fatal("default lifecycleContext did not cancel on SIGTERM")
		}
		require.ErrorIs(t, sigCtx.Err(), context.Canceled)
		require.NoError(t, parent.Err())
	})

	t.Run("unset cobra command context falls back to background", func(t *testing.T) {
		cmd := &cobra.Command{Use: "controller"}
		sigCtx, stop := (&Options{DisableSignalHandler: true}).lifecycleContext(cmd.Context())
		require.NoError(t, sigCtx.Err())
		stop()
		require.ErrorIs(t, sigCtx.Err(), context.Canceled)
	})
}
