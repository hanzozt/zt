/*
	Copyright NetFoundry Inc.

	Licensed under the Apache License, Version 2.0 (the "License");
	you may not use this file except in compliance with the License.
	You may obtain a copy of the License at

	https://www.apache.org/licenses/LICENSE-2.0

	Unless required by applicable law or agreed to in writing, software
	distributed under the License is distributed on an "AS IS" BASIS,
	WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
	See the License for the specific language governing permissions and
	limitations under the License.
*/

package run

import (
	"context"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/hanzozt/zt/v2/zt/tunnel"
	"github.com/hanzozt/zt/v2/zt/util"
	"github.com/michaelquigley/pfxlog"
	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
)

type Options struct {
	// SDKDrain is an optional embedded-router preStop signal. It does not stop the controller.
	SDKDrain <-chan struct{}

	// DisableSignalHandler disables the built-in SIGINT/SIGTERM signal handler
	// in Controller, Router, ControllerAction.Run, and RouterAction.Run so an
	// embedding process can drive shutdown strictly through cmd.Context().
	DisableSignalHandler bool

	Verbose      bool
	LogFormatter string

	CliAgentEnabled bool
	CliAgentAddr    string
	CliAgentAlias   string
}

func (self *Options) lifecycleContext(parent context.Context) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	if self.DisableSignalHandler {
		return context.WithCancel(parent)
	}
	return signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
}

func (self *Options) BindFlags(cmd *cobra.Command) {
	cmd.PersistentFlags().BoolVarP(&self.Verbose, "verbose", "v", false, "Enable verbose logging")
	cmd.PersistentFlags().StringVar(&self.LogFormatter, "log-formatter", "", "Specify log formatter [json|pfxlog|text]")

	cmd.PersistentFlags().BoolVarP(&self.CliAgentEnabled, "cliagent", "a", true, "Enable/disabled CLI Agent (enabled by default)")
	cmd.PersistentFlags().StringVar(&self.CliAgentAddr, "cli-agent-addr", "", "Specify where CLI Agent should listen (ex: unix:/tmp/myfile.sock or tcp:127.0.0.1:10001)")
	cmd.PersistentFlags().StringVar(&self.CliAgentAlias, "cli-agent-alias", "", "Alias which can be used by zt agent commands to find this instance")
}

func (self *Options) PreRun(_ *cobra.Command, _ []string) {
	if self.Verbose {
		logrus.SetLevel(logrus.DebugLevel)
	}

	switch self.LogFormatter {
	case "pfxlog":
		pfxlog.SetFormatter(pfxlog.NewFormatter(pfxlog.DefaultOptions().SetTrimPrefix("github.com/hanzozt/").StartingToday()))
	case "json":
		pfxlog.SetFormatter(&logrus.JSONFormatter{TimestampFormat: "2006-01-02T15:04:05.000Z"})
	case "text":
		pfxlog.SetFormatter(&logrus.TextFormatter{})
	default:
		// let logrus do its own thing
	}

	util.LogReleaseVersionCheck()
}

func NewRunCmd(out, err io.Writer) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run Hanzo ZT components, such as the controller and router",
	}

	cmd.AddCommand(NewRunControllerCmd())
	cmd.AddCommand(NewRunRouterCmd())
	cmd.AddCommand(tunnel.NewTunnelCmd(false))
	cmd.AddCommand(NewQuickStartCmd(out, err, context.Background()))

	return cmd
}
