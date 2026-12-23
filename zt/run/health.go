package run

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"

	"github.com/hanzozt/zt/v2/common/pqtls"
)

// edgeAPIHealth returns the check the Quasar leader runs before each renew:
// GET /edge/client/v1/version on this process's own edge API over loopback,
// pure ML-KEM-1024 TLS 1.3, the server certificate verified against the
// ML-DSA-65 CA in $ZT_HOME/pki/hanzo-pq-ca.crt for serverName. Anything but
// 200 fails it, so a controller that listens but does not answer fails too.
func edgeAPIHealth(home, serverName, port string) (func(context.Context) error, error) {
	caPath := filepath.Join(home, "pki", "hanzo-pq-ca.crt")
	pem, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("edge API health CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("edge API health CA %s: no certificate", caPath)
	}
	tlsCfg := pqtls.NewConfig()
	tlsCfg.RootCAs = roots
	tlsCfg.ServerName = serverName
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   tlsCfg,
		DisableKeepAlives: true,
		Proxy:             nil,
	}}
	url := "https://" + net.JoinHostPort("127.0.0.1", port) + "/edge/client/v1/version"
	return func(ctx context.Context) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("edge API %s: %s", url, resp.Status)
		}
		return nil
	}, nil
}
