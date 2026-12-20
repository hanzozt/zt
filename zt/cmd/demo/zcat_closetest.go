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

package demo

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/hanzozt/foundation/v2/debugz"
	"github.com/hanzozt/sdk-golang/zt"
	"github.com/michaelquigley/pfxlog"
	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
)

type zcatCloseTestAction struct {
	verbose      bool
	logFormatter string
	configFile   string
}

func newZcatCloseTestCmd() *cobra.Command {
	action := &zcatCloseTestAction{}

	cmd := &cobra.Command{
		Use:     "zcatCloseTest <destination>",
		Example: "zt demo zcatCloseTest tcp:localhost:1234 or zt demo zcatCloseTest -i zcatCloseTest.json zt:echo",
		Short:   "A simple network cat facility which can run over tcp or zt",
		Args:    cobra.ExactArgs(1),
		Run:     action.run,
	}

	// allow interspersing positional args and flags
	cmd.Flags().SetInterspersed(true)
	cmd.Flags().BoolVarP(&action.verbose, "verbose", "v", false, "Enable verbose logging")
	cmd.Flags().StringVar(&action.logFormatter, "log-formatter", "", "Specify log formatter [json|pfxlog|text]")
	cmd.Flags().StringVarP(&action.configFile, "identity", "i", "", "Specify the Hanzo ZT identity to use. If not specified the Hanzo ZT listener won't be started")
	cmd.Flags().SetInterspersed(true)

	return cmd
}

func (self *zcatCloseTestAction) initLogging() {
	logLevel := logrus.InfoLevel
	if self.verbose {
		logLevel = logrus.DebugLevel
	}

	options := pfxlog.DefaultOptions().SetTrimPrefix("github.com/hanzozt/").NoColor()
	pfxlog.GlobalInit(logLevel, options)

	switch self.logFormatter {
	case "pfxlog":
		pfxlog.SetFormatter(pfxlog.NewFormatter(pfxlog.DefaultOptions().SetTrimPrefix("github.com/hanzozt/").StartingToday()))
	case "json":
		pfxlog.SetFormatter(&logrus.JSONFormatter{TimestampFormat: "2006-01-02T15:04:05.000Z"})
	case "text":
		pfxlog.SetFormatter(&logrus.TextFormatter{})
	default:
		// let logrus do its own thing
	}
}

func (self *zcatCloseTestAction) run(_ *cobra.Command, args []string) {
	self.initLogging()

	log := pfxlog.Logger()

	parts := strings.Split(args[0], ":")
	if len(parts) < 2 {
		log.Fatalf("destination %v is invalid. destination must be of the form network:address", args[0])
	}
	network := parts[0]
	addr := strings.Join(parts[1:], ":")

	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "stack") {
			debugz.DumpStack()
			fmt.Println("===============================================================")
		} else {
			if err := self.sendRecv(network, addr, scanner.Text()); err != nil {
				panic(err)
			}
		}
	}
}

func (self *zcatCloseTestAction) sendRecv(network, addr, line string) error {
	log := pfxlog.Logger()

	var conn net.Conn
	var err error

	log.Debugf("dialing %v:%v", network, addr)
	if network == "tcp" || network == "udp" {
		conn, err = net.Dial(network, addr)
	} else if network == "zt" {
		ztConfig, cfgErr := zt.NewConfigFromFile(self.configFile)
		if cfgErr != nil {
			log.WithError(cfgErr).Fatalf("unable to load zt identity from [%v]", self.configFile)
		}

		dialIdentifier := ""
		if atIdx := strings.IndexByte(addr, '@'); atIdx > 0 {
			dialIdentifier = addr[:atIdx]
			addr = addr[atIdx+1:]
		}

		ztContext, ctxErr := zt.NewContext(ztConfig)
		if ctxErr != nil {
			pfxlog.Logger().WithError(err).Fatal("could not create sdk context from config")
		}

		defer func() {
			ztContext.Close()
		}()

		dialOptions := &zt.DialOptions{
			ConnectTimeout: 5 * time.Second,
			Identity:       dialIdentifier,
		}
		conn, err = ztContext.DialWithOptions(addr, dialOptions)
	} else {
		log.Fatalf("invalid network '%v'. valid values are ['zt', 'tcp', 'udp']", network)
	}

	if err != nil {
		log.WithError(err).Fatalf("unable to dial %v:%v", network, addr)
	}

	log.Debugf("connected to %v:%v", network, addr)

	n, err := conn.Write([]byte(line))
	if err != nil {
		return err
	}

	buf := make([]byte, n)
	if _, err = conn.Read(buf); err != nil {
		return err
	}
	fmt.Println(string(buf))
	return nil
}
