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
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/hanzozt/xweb/v3"
	"github.com/hanzozt/zt/v2/common/bindpoints"
	"github.com/hanzozt/zt/v2/common/version"
	"github.com/hanzozt/zt/v2/router"
	"github.com/hanzozt/zt/v2/router/env"
	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
)

var routerBindPointMu sync.Mutex

// ensureRouterBindPointFactory registers the router's legacy bind-point factory
// only when no factory is already registered. Registering a second factory when
// an in-process controller already registered BindPointListenerFactory causes
// xweb.Server.Start() to open every bind point twice ("handler for protocol[h2]
// already exists").
func ensureRouterBindPointFactory() {
	routerBindPointMu.Lock()
	defer routerBindPointMu.Unlock()
	if len(xweb.BindPointListenerFactoryRegistry) > 0 {
		return
	}
	xweb.BindPointListenerFactoryRegistry = []xweb.BindPointListenerFactory{
		&bindpoints.LegacyBindPointListenerFactory{},
	}
}

func NewRunRouterCmd() *cobra.Command {
	action := &RouterAction{}
	return NewCustomRunRouterCommand("router", "Start the router with the given configuration", action)
}

func NewCustomRunRouterCommand(name string, desc string, action *RouterAction) *cobra.Command {
	var cmd = &cobra.Command{
		Use:    fmt.Sprintf("%s <config>", name),
		Short:  desc,
		Args:   cobra.ExactArgs(1),
		Run:    action.Run,
		PreRun: action.PreRun,
	}

	action.BindFlags(cmd)

	//flags are added to an internal map and read later on, see getFlags()
	cmd.Flags().BoolVar(&action.EnableDebugOps, "debug-ops", false, "Enable/disable debug agent operations (disabled by default)")
	cmd.Flags().BoolVarP(&action.ForceCertificateExtension, "extend", "e", false, "force extension of enrollment certificates on startup")
	return cmd
}

type RouterAction struct {
	Options
	EnableDebugOps            bool
	ForceCertificateExtension bool

	// Embedded marks a router that shares its process with other services. It
	// waits for a controller however long that takes, where a router on its own
	// exits after the configured startup timeout.
	Embedded bool
}

func (self *RouterAction) Run(cmd *cobra.Command, args []string) {
	sigCtx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := self.RunWithContext(sigCtx, args[0]); err != nil {
		logrus.WithError(err).Fatal("error starting")
	}
}

// RunWithContext runs one router lifecycle bound to ctx and shuts down cleanly
// when ctx is cancelled. Safe to run concurrently alongside an in-process controller.
func (self *RouterAction) RunWithContext(ctx context.Context, cfgPath string) error {
	ensureRouterBindPointFactory()
	startLogger := logrus.WithField("version", version.GetVersion()).
		WithField("go-version", version.GetGoVersion()).
		WithField("os", version.GetOS()).
		WithField("arch", version.GetArchitecture()).
		WithField("build-date", version.GetBuildDate()).
		WithField("revision", version.GetRevision()).
		WithField("configFile", cfgPath)

	config, err := env.LoadConfig(cfgPath)
	if err != nil {
		startLogger.WithError(err).Error("error loading zt router config")
		return err
	}

	config.Edge.ForceExtendEnrollment = self.ForceCertificateExtension
	if self.Embedded {
		config.Ctrl.StartupTimeout = 0
	}

	startLogger = startLogger.WithField("routerId", config.Id.Token)
	startLogger.Info("starting zt router")

	r := router.Create(config, version.GetCmdBuildInfo())
	r.SDKDrain = self.SDKDrain

	if self.CliAgentEnabled {
		if self.EnableDebugOps {
			config.EnableDebugOps = true
		}

		r.RunCliAgent(self.CliAgentAddr, self.CliAgentAlias)
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-runCtx.Done()
		if err := r.Shutdown(); err != nil {
			logrus.WithError(err).Error("error shutting down zt router")
		}
	}()

	err = r.Run()
	cancelRun()
	<-shutdownDone
	if err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}
