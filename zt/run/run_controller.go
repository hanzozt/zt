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
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/hanzozt/zt/v2/controller/config"

	"github.com/hanzozt/agent"
	"github.com/hanzozt/foundation/v2/errorz"
	"github.com/hanzozt/storage"
	"github.com/hanzozt/zt/v2/common/version"
	"github.com/hanzozt/zt/v2/controller"
	"github.com/hanzozt/zt/v2/controller/quasarha"
	"github.com/hanzozt/zt/v2/controller/server"
	"github.com/michaelquigley/pfxlog"
	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
)

func formatRootCause(err error) string {
	if err == nil {
		return ""
	}

	// Prefer ApiError cause if present
	var apiErr *errorz.ApiError
	if errors.As(err, &apiErr) {
		if apiErr.Cause != nil {
			// apiErr may wrap a generic message; print the cause chain
			return fmt.Sprintf("%v", apiErr.Cause)
		}
		return fmt.Sprintf("%v", apiErr)
	}

	// Fall back to deepest unwrap
	root := err
	for {
		next := errors.Unwrap(root)
		if next == nil {
			break
		}
		root = next
	}
	if root == err {
		return fmt.Sprintf("%v", err)
	}
	return fmt.Sprintf("%v (root cause: %v)", err, root)
}

func NewRunControllerCmd() *cobra.Command {
	action := &ControllerAction{}

	cmd := &cobra.Command{
		Use:    "controller <config>",
		Short:  "Run an Hanzo ZT controller with the given configuration",
		Args:   cobra.ExactArgs(1),
		Run:    action.Run,
		PreRun: action.PreRun,
	}

	action.BindFlags(cmd)
	return cmd
}

type ControllerAction struct {
	Options
	fabricController *controller.Controller
	edgeController   *server.Controller
}

func (self *ControllerAction) Run(cmd *cobra.Command, args []string) {
	if quasarha.Enabled() {
		haCfg, err := quasarha.ConfigFromEnv()
		if err != nil {
			logrus.WithError(err).Error("invalid hanzod Quasar HA configuration")
			os.Exit(1)
		}
		if haCfg.Probe, err = quasarha.ProbeFromConfig(args[0]); err != nil {
			logrus.WithError(err).Error("unable to resolve controller API address for Quasar HA")
			os.Exit(1)
		}
		dbPath, err := quasarha.DBPathFromConfig(args[0])
		if err != nil {
			logrus.WithError(err).Error("unable to resolve controller db path for Quasar HA")
			os.Exit(1)
		}
		sup, err := quasarha.NewSupervisor(haCfg, dbPath)
		if err != nil {
			logrus.WithError(err).Error("unable to initialize hanzod Quasar HA supervisor")
			os.Exit(1)
		}
		sigCtx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := sup.Run(sigCtx, func(leaderCtx context.Context, onDBReady func(db storage.Db)) error {
			return (&ControllerAction{Options: self.Options}).RunWithContext(leaderCtx, args[0], onDBReady)
		}); err != nil {
			logrus.WithError(err).Error("hanzod Quasar HA supervisor exited with error")
			os.Exit(1)
		}
		return
	}

	sigCtx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := self.RunWithContext(sigCtx, args[0], nil); err != nil {
		os.Exit(1)
	}
}

// RunWithContext executes one controller lifecycle under ctx and shuts down
// cleanly when ctx is cancelled. If onDBReady is non-nil, it is invoked once
// the controller's storage.Db is initialized.
func (self *ControllerAction) RunWithContext(ctx context.Context, cfgPath string, onDBReady func(db storage.Db)) error {
	startLogger :=
		logrus.WithField("version", version.GetVersion()).
			WithField("go-version", version.GetGoVersion()).
			WithField("os", version.GetOS()).
			WithField("arch", version.GetArchitecture()).
			WithField("build-date", version.GetBuildDate()).
			WithField("revision", version.GetRevision())

	if delaySecondsStr := os.Getenv("DELAY_START_SECONDS"); delaySecondsStr != "" {
		delaySeconds, err := strconv.Atoi(delaySecondsStr)
		if err != nil {
			pfxlog.Logger().WithError(err).Error("could not parse DELAY_START_SECONDS, using default value of 10s")
			delaySeconds = 10
		} else if delaySeconds < 1 || delaySeconds > 120 {
			pfxlog.Logger().Errorf("invalid value '%d' for DELAY_START_SECONDS, using default value of 10s", delaySeconds)
		}

		pfxlog.Logger().Infof("delaying start-up for %d seconds", delaySeconds)
		time.Sleep(time.Duration(delaySeconds) * time.Second)
	}

	ctrlConfig, err := config.LoadConfig(cfgPath)
	if err != nil {
		startLogger.WithError(err).Error("error starting zt-controller")
		return err
	}

	startLogger = startLogger.WithField("nodeId", ctrlConfig.Id.Token)
	startLogger.Info("starting zt-controller")

	if self.fabricController, err = controller.NewController(ctrlConfig, version.GetCmdBuildInfo()); err != nil {
		cause := formatRootCause(err)
		startLogger.WithError(err).
			WithField("cause", cause).
			Errorf("unable to create fabric controller (cause: %s)", cause)
		return err
	}

	self.edgeController, err = server.NewController(self.fabricController)
	if err != nil {
		cause := formatRootCause(err)
		startLogger.WithError(err).
			WithField("cause", cause).
			Errorf("unable to create edge controller (cause: %s)", cause)
		self.fabricController.Shutdown()
		return err
	}

	self.edgeController.Initialize()

	if self.CliAgentEnabled {
		options := agent.Options{
			Addr:       self.CliAgentAddr,
			AppId:      ctrlConfig.Id.Token,
			AppType:    "controller",
			AppVersion: version.GetVersion(),
			AppAlias:   self.CliAgentAlias,
		}
		options.CustomOps = map[byte]func(conn net.Conn) error{
			agent.CustomOpAsync: self.fabricController.HandleCustomAgentAsyncOp,
		}
		if err := agent.Listen(options); err != nil {
			pfxlog.Logger().WithError(err).Error("unable to start CLI agent")
		}
	}

	if onDBReady != nil {
		onDBReady(self.fabricController.GetDb())
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-runCtx.Done()
		pfxlog.Logger().Info("context cancelled, shutting down")
		self.edgeController.Shutdown()
		self.fabricController.Shutdown()
		pfxlog.Logger().Info("shutdown complete")
	}()

	self.edgeController.Run()
	runErr := self.fabricController.Run()
	cancelRun()
	<-shutdownDone
	if runErr != nil && ctx.Err() == nil {
		cause := formatRootCause(runErr)
		startLogger.WithError(runErr).
			WithField("cause", cause).
			Errorf("fabric controller exited with error (cause: %s)", cause)
		return runErr
	}
	return nil
}
