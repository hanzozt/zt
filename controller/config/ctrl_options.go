package config

import (
	"time"

	"github.com/hanzozt/channel/v4"
)

const (
	// DefaultCtrlOutQueueSize gives controller->router control channels burst
	// headroom so HA failovers and rolling upgrades cannot saturate the default
	// 4-slot queue.
	DefaultCtrlOutQueueSize = 256

	// DefaultCtrlWriteTimeout bounds writes on controller->router control
	// sockets so dead peers fail fast instead of wedging the channel writer.
	DefaultCtrlWriteTimeout = 5 * time.Second
)

func applyCtrlChannelDefaults(opts *channel.Options) *channel.Options {
	if opts == nil {
		opts = channel.DefaultOptions()
	}
	if opts.OutQueueSize == channel.DefaultOutQueueSize {
		opts.OutQueueSize = DefaultCtrlOutQueueSize
	}
	if opts.WriteTimeout <= 0 {
		opts.WriteTimeout = DefaultCtrlWriteTimeout
	}
	return opts
}
