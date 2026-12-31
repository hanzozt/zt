package config

import (
	"testing"
	"time"

	"github.com/hanzozt/channel/v4"
)

func TestApplyCtrlChannelDefaults(t *testing.T) {
	opts := applyCtrlChannelDefaults(channel.DefaultOptions())
	if opts.OutQueueSize != DefaultCtrlOutQueueSize {
		t.Fatalf("OutQueueSize = %d, want %d", opts.OutQueueSize, DefaultCtrlOutQueueSize)
	}
	if opts.WriteTimeout != DefaultCtrlWriteTimeout {
		t.Fatalf("WriteTimeout = %v, want %v", opts.WriteTimeout, DefaultCtrlWriteTimeout)
	}

	custom := channel.DefaultOptions()
	custom.OutQueueSize = 512
	custom.WriteTimeout = 10 * time.Second
	got := applyCtrlChannelDefaults(custom)
	if got.OutQueueSize != 512 {
		t.Fatalf("custom OutQueueSize = %d, want 512", got.OutQueueSize)
	}
	if got.WriteTimeout != 10*time.Second {
		t.Fatalf("custom WriteTimeout = %v, want 10s", got.WriteTimeout)
	}
}
