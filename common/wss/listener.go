package wss

import (
	"crypto/tls"
	"io"
	"net/http"
	"time"

	"github.com/gorilla/mux"
	"github.com/gorilla/websocket"
	"github.com/hanzozt/identity"
	"github.com/hanzozt/transport/v2"
	transporttls "github.com/hanzozt/transport/v2/tls"
	"github.com/michaelquigley/pfxlog"
	"github.com/pkg/errors"
	"github.com/sirupsen/logrus"
)

type wssListener struct {
	log     *logrus.Entry
	acceptF func(transport.Conn)
	cfg     *Config
	upgrader websocket.Upgrader
}

func (listener *wssListener) handleWebsocket(w http.ResponseWriter, r *http.Request) {
	log := listener.log
	log.Info("entered")

	c, err := listener.upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.WithError(err).Error("websocket upgrade failed. Failure not recoverable.")
		return
	}

	var zero time.Time
	_ = c.SetReadDeadline(zero)

	cfg := listener.cfg.Identity.ServerTLSConfig().Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	cfg.ClientCAs = cfg.RootCAs

	connWrapper := &connImpl{
		ws:  c,
		log: log,
		cfg: listener.cfg,
	}

	tlsConn := tls.Server(connWrapper, cfg)
	if err = tlsConn.Handshake(); err != nil {
		log.WithError(err).Error("unable to establish tls over websocket")
		_ = c.Close()
		return
	}

	detail := &transport.ConnectionDetail{
		Address: Type + ":" + c.UnderlyingConn().RemoteAddr().String(),
		InBound: true,
		Name:    Type,
	}

	connection := transporttls.NewConnection(detail, tlsConn)
	listener.acceptF(connection)
	go connWrapper.pinger()
}

func Listen(bindAddress string, name string, i *identity.TokenId, acceptF func(transport.Conn), tcfg transport.Configuration) (io.Closer, error) {
	log := pfxlog.ContextLogger(name + "/" + Type + ":" + bindAddress)

	cfg := NewDefaultConfig()
	cfg.Identity = i

	if tcfg != nil {
		if err := cfg.Load(tcfg); err != nil {
			return nil, errors.Wrap(err, "load configuration")
		}
	}
	logrus.Info(cfg.Dump("ws.Config"))

	return startHttpServer(log.Entry, bindAddress, cfg, acceptF)
}

func startHttpServer(log *logrus.Entry, bindAddress string, cfg *Config, acceptF func(transport.Conn)) (io.Closer, error) {
	log.Infof("starting HTTP (websocket) server at bindAddress [%s]", bindAddress)

	listener := &wssListener{
		log:     log,
		acceptF: acceptF,
		cfg:     cfg,
		upgrader: websocket.Upgrader{
			HandshakeTimeout:  cfg.HandshakeTimeout,
			ReadBufferSize:    cfg.ReadBufferSize,
			WriteBufferSize:   cfg.WriteBufferSize,
			EnableCompression: cfg.EnableCompression,
			CheckOrigin:       func(r *http.Request) bool { return true },
		},
	}

	router := mux.NewRouter()
	router.HandleFunc("/ws", listener.handleWebsocket).Methods("GET")

	// RFC 6455 Upgrade requires HTTP/1.1; advertising h2 causes reverse proxies
	// (hanzo-edge / Cloudflare) to attempt Upgrade over HTTP/2 and return 502.
	tlsConfig := cfg.Identity.ServerTLSConfig().Clone()
	tlsConfig.MinVersion = tls.VersionTLS13
	tlsConfig.ClientAuth = tls.NoClientCert
	tlsConfig.NextProtos = []string{"http/1.1"}

	httpServer := &http.Server{
		Addr:         bindAddress,
		WriteTimeout: cfg.WriteTimeout,
		ReadTimeout:  cfg.ReadTimeout,
		IdleTimeout:  cfg.IdleTimeout,
		Handler:      router,
		TLSConfig:    tlsConfig,
	}

	nl, err := transporttls.ListenTLS(bindAddress, "wss", tlsConfig)
	if err != nil {
		return nil, err
	}

	go func() {
		if err := httpServer.Serve(nl); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.WithError(err).Error("wss server stopped unexpectedly")
		}
	}()

	return &serverCloser{httpServer: httpServer, ln: nl}, nil
}

type serverCloser struct {
	httpServer *http.Server
	ln         io.Closer
}

func (s *serverCloser) Close() error {
	_ = s.httpServer.Close()
	return s.ln.Close()
}
