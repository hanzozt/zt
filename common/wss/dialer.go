package wss

import (
	"crypto/tls"
	"net"
	"net/url"
	"time"

	"github.com/gorilla/websocket"
	"github.com/hanzozt/identity"
	"github.com/hanzozt/transport/v2"
	transporttls "github.com/hanzozt/transport/v2/tls"
	log "github.com/sirupsen/logrus"
)

// Dial opens a strict TLS 1.3 WebSocket using system roots for the outer HTTPS
// hop (allowing proxied/CDN edge termination such as Cloudflare), then wraps
// the binary stream in a second end-to-end ZT mTLS session using i.
func Dial(name string, u url.URL, i *identity.TokenId, timeout time.Duration, tcfg transport.Configuration) (transport.Conn, error) {
	host, _, err := net.SplitHostPort(u.Host)
	if err != nil {
		host = u.Host
	}
	outerTLS := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"http/1.1"},
	}
	return dialWithOuterTLS(name, u, i, timeout, outerTLS, tcfg)
}

func dialWithOuterTLS(name string, u url.URL, i *identity.TokenId, timeout time.Duration, outerTLS *tls.Config, _ transport.Configuration) (transport.Conn, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	innerTLS := ClientTLSConfig(u, i)
	dialer := websocket.Dialer{
		HandshakeTimeout: timeout,
		TLSClientConfig:  outerTLS,
	}

	wsConn, httpResp, err := dialer.Dial(u.String(), nil)
	if err != nil {
		return nil, err
	}
	if httpResp != nil {
		log.Debugf("httpResp %s", httpResp.Status)
	}

	detail := &transport.ConnectionDetail{
		Address: Type + ":" + u.Host,
		InBound: false,
		Name:    name,
	}
	return transporttls.NewConnection(detail, tls.Client(&connImpl{ws: wsConn}, innerTLS)), nil
}

func DialWithLocalBinding(name string, u url.URL, _ string, i *identity.TokenId, timeout time.Duration, tcfg transport.Configuration) (transport.Conn, error) {
	return Dial(name, u, i, timeout, tcfg)
}
