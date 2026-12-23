// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Slim client-only Hanzo ZT binary (`hanzo-zt`): tunnel (host/proxy/run) and
// version only — omits controller, router, PKI, and demo subsystems to keep
// desktop/node installs small and reduce client attack surface.
package main

import (
	"fmt"
	"os"

	"github.com/hanzozt/transport/v2"
	"github.com/hanzozt/transport/v2/tcp"
	"github.com/hanzozt/transport/v2/tls"
	"github.com/hanzozt/transport/v2/ws"
	"github.com/hanzozt/transport/v2/wss"
	"github.com/hanzozt/zt/v2/common/build"
	"github.com/hanzozt/zt/v2/common/version"
	"github.com/hanzozt/zt/v2/zt/cmd/common"
	"github.com/hanzozt/zt/v2/zt/tunnel"
	"github.com/michaelquigley/pfxlog"
	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
)

func init() {
	options := pfxlog.DefaultOptions().SetTrimPrefix("github.com/hanzozt/").NoColor()
	pfxlog.GlobalInit(logrus.InfoLevel, options)

	transport.AddAddressParser(tls.AddressParser{})
	transport.AddAddressParser(tcp.AddressParser{})
	transport.AddAddressParser(ws.AddressParser{})
	transport.AddAddressParser(wss.AddressParser{})

	build.InitBuildInfo(version.GetCmdBuildInfo())
}

func main() {
	root := &cobra.Command{
		Use:           "hanzo-zt",
		Short:         "Hanzo ZT — slim zero-trust client tunneler (host/proxy)",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	tun := tunnel.NewTunnelCmd(true)
	tun.Hidden = false
	root.AddCommand(tun)
	root.AddCommand(common.NewVersionCmd())

	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
