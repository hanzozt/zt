package wss

import (
	"crypto/tls"
	"net"
	"net/url"

	"github.com/hanzozt/identity"
)

func ClientTLSConfig(u url.URL, i *identity.TokenId) *tls.Config {
	tlsConfig := i.Identity.ClientTLSConfig().Clone()
	tlsConfig.MinVersion = tls.VersionTLS13

	if tlsConfig.ServerName == "" {
		host, _, err := net.SplitHostPort(u.Host)
		if err != nil {
			host = u.Host
		}
		tlsConfig.ServerName = host
	}
	return tlsConfig
}
