package run

import (
	"context"
	"fmt"
	"net"
	"time"
)

// listenersAccept returns the check the Quasar leader runs before each renew:
// the controller's edge API and control-plane listeners both accept a TCP
// connection on loopback. A leader whose controller stopped listening gives the
// lease up instead of holding the mesh.
func listenersAccept(ports ...string) func(context.Context) error {
	return func(ctx context.Context) error {
		d := net.Dialer{Timeout: 3 * time.Second}
		for _, port := range ports {
			conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", port))
			if err != nil {
				return fmt.Errorf("controller listener :%s: %w", port, err)
			}
			_ = conn.Close()
		}
		return nil
	}
}
