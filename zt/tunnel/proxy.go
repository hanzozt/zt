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

package tunnel

import (
	"math"
	"net"
	"strconv"

	"github.com/hanzozt/zt/v2/tunnel/intercept/proxy"
	"github.com/pkg/errors"
	"github.com/spf13/cobra"
)

const (
	bindFlag     = "bind"
	dialOnlyFlag = "dial-only"
	socksFlag    = "socks"
)

func NewProxyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "proxy [service-name:port] [sevice-name:port]",
		Short:   "Run in 'proxy' mode",
		Long:    "The 'proxy' intercept mode creates a network listener for each service that is intercepted. Service:port pairs are optional - when none are provided, proxy listeners will be created dynamically for dialable services with proxy.v1 configurations.",
		RunE:    runProxy,
		PostRun: rootPostRun,
	}
	cmd.Flags().String(bindFlag, net.IPv4zero.String(), "IPv4 address the listeners bind to, e.g. 127.0.0.1 to keep a dial on this machine")
	cmd.Flags().Bool(dialOnlyFlag, false, "Do not host services this identity may bind; dial only")
	cmd.Flags().String(socksFlag, "", "Loopback-only SOCKS5 listen address (e.g. 127.0.0.1:1085) to multiplex all dialable services")
	return cmd
}

// proxyBind parses --bind: an IPv4 address, since the listeners are tcp4/udp4.
func proxyBind(s string) (net.IP, error) {
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil {
		return nil, errors.Errorf("--%s %q is not an IPv4 address", bindFlag, s)
	}
	return ip.To4(), nil
}

// proxySocks validates --socks: empty (disabled) or a loopback-only host:port.
func proxySocks(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	if err := proxy.ValidateSocksAddr(s); err != nil {
		return "", errors.Wrapf(err, "invalid --%s", socksFlag)
	}
	return s, nil
}

func runProxy(cmd *cobra.Command, args []string) error {
	// Fiddle with the poll rate and resolver settings if the user didn't want anything special.
	if flag := cmd.Flag(svcPollRateFlag); !flag.Changed {
		_ = flag.Value.Set(strconv.FormatUint(math.MaxUint32, 10))
	}
	if flag := cmd.Flag(resolverCfgFlag); !flag.Changed {
		_ = flag.Value.Set("")
	}
	bind, err := proxyBind(cmd.Flag(bindFlag).Value.String())
	if err != nil {
		return err
	}
	socksAddr, err := proxySocks(cmd.Flag(socksFlag).Value.String())
	if err != nil {
		return err
	}
	if interceptor, err = proxy.NewWithSocks(proxy.DefaultAlerter{}, bind, args, socksAddr); err != nil {
		return errors.Wrap(err, "failed to initialize proxy interceptor")
	}
	return nil
}
