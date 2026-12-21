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
	"strings"
	"unicode"

	"github.com/hanzozt/zt/v2/tunnel/intercept/proxy"
	"github.com/pkg/errors"
	"github.com/spf13/cobra"
)

const bindFlag = "bind"
const dialOnlyFlag = "dial-only"

func NewProxyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "proxy [service-name:port]...",
		Short: "Run in 'proxy' mode",
		Long:  "The 'proxy' intercept mode creates a network listener for each service that is intercepted. Service:port pairs are optional - when none are provided, proxy listeners will be created dynamically for dialable services with proxy.v1 configurations.",
		RunE:  runProxy,
	}
	cmd.Flags().String(bindFlag, net.IPv4zero.String(), "IPv4 address the listeners bind to, e.g. 127.0.0.1 to keep a dial on this machine")
	cmd.Flags().Bool(dialOnlyFlag, false, "Only dial explicit service:port pairs over loopback TCP. No hosting, dynamic proxies, DNS listener or CLI agent.")
	cmd.Flags().Bool("stdio", false, "Carry one Factory SSH circuit over stdin and stdout without a listener")
	cmd.Flags().String("expect-identity", "", "Require this ZT identity ID for --stdio")
	cmd.Flags().StringArray("token-arg", nil, "Literal argument to --token-command in --stdio mode (repeatable, no shell or word splitting)")
	cmd.MarkFlagsRequiredTogether("stdio", "expect-identity")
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

// A nil service list selects the general proxy. Dial-only always returns
// an explicit nonempty list so it cannot fall back to dynamic discovery.
func proxyOptions(cmd *cobra.Command, args []string) (net.IP, []string, error) {
	dialOnly, err := cmd.Flags().GetBool(dialOnlyFlag)
	if err != nil {
		return nil, nil, err
	}
	bind := cmd.Flag(bindFlag)
	if !dialOnly {
		ip, err := proxyBind(bind.Value.String())
		return ip, nil, err
	}
	addr := "127.0.0.1"
	if bind.Changed {
		addr = bind.Value.String()
	}
	ip, err := proxyBind(addr)
	if err != nil || !ip.IsLoopback() || strings.Contains(addr, ":") {
		return nil, nil, errors.New("--dial-only requires an IPv4 loopback address")
	}
	if len(args) == 0 {
		return nil, nil, errors.New("--dial-only requires at least one service:port")
	}

	names := make([]string, 0, len(args))
	usedNames := make(map[string]bool)
	usedPorts := make(map[uint64]bool)
	for _, arg := range args {
		name, suffix, found := strings.Cut(arg, ":")
		port, proto, explicit := strings.Cut(suffix, ":")
		if !found || name == "" || strings.ContainsAny(name, "*?") || strings.IndexFunc(name, unicode.IsSpace) >= 0 || (explicit && proto != "tcp") {
			return nil, nil, errors.New("--dial-only requires explicit service:port[:tcp] pairs")
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return nil, nil, errors.New("--dial-only requires a TCP port between 1 and 65535")
		}
		if usedNames[name] || usedPorts[n] {
			return nil, nil, errors.New("--dial-only requires unique services and TCP ports")
		}
		usedNames[name], usedPorts[n] = true, true
		names = append(names, name)
	}
	return ip, names, nil
}

func runProxy(cmd *cobra.Command, args []string) error {
	if stdio, _ := cmd.Flags().GetBool("stdio"); stdio {
		target, err := stdioOptions(cmd, args)
		if err != nil {
			return err
		}
		return runStdio(cmd, target)
	}
	if cmd.Flags().Changed("expect-identity") || cmd.Flags().Changed("token-arg") {
		return errors.New("--expect-identity and --token-arg require --stdio")
	}
	bind, names, err := proxyOptions(cmd, args)
	if err != nil {
		return err
	}
	if names != nil {
		if cmd.Flag("identity-dir").Value.String() != "" {
			return errors.New("--dial-only requires a single identity")
		}
		if flag := cmd.Flag(resolverCfgFlag); flag.Changed && flag.Value.String() != "" {
			return errors.New("--dial-only cannot run a DNS resolver")
		}
	} else if flag := cmd.Flag(svcPollRateFlag); !flag.Changed {
		_ = flag.Value.Set(strconv.FormatUint(math.MaxUint32, 10))
	}
	if flag := cmd.Flag(resolverCfgFlag); !flag.Changed {
		_ = flag.Value.Set("")
	}
	if interceptor, err = proxy.New(proxy.DefaultAlerter{}, bind, args); err != nil {
		return errors.Wrap(err, "failed to initialize proxy interceptor")
	}
	runTunnel(cmd, names)
	return nil
}
