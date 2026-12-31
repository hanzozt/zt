package env

import (
	"time"

	"github.com/hanzozt/channel/v4"
)

const (
	// DefaultCtrlOutQueueSize prevents router->controller burst traffic
	// (heartbeats, terminator updates, EdgeConnectType dials) from saturating
	// channel.DefaultOutQueueSize (4) during HA controller failover or rolling
	// upgrades.
	DefaultCtrlOutQueueSize = 256

	// DefaultCtrlWriteTimeout bounds socket writes on the router->controller
	// control channel so a silently dropped or failed-over controller socket
	// cannot hang writes indefinitely and wedge the send queue.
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
