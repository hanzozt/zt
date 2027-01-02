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

package proxy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/hanzozt/zt/v2/tunnel"
	"github.com/hanzozt/zt/v2/tunnel/entities"
	"github.com/michaelquigley/pfxlog"
)

const (
	socks5Version = 0x05

	socks5AuthNone     = 0x00
	socks5AuthNoAccept = 0xFF

	socks5CmdConnect = 0x01

	socks5AtypIPv4   = 0x01
	socks5AtypDomain = 0x03

	socks5RepSucceeded            = 0x00
	socks5RepGeneralFailure       = 0x01
	socks5RepHostUnreachable      = 0x04
	socks5RepCommandNotSupported  = 0x07
	socks5RepAddrTypeNotSupported = 0x08

	socks5HandshakeTimeout = 10 * time.Second
)

// ValidateSocksAddr ensures addr is a host:port pair bound strictly to a
// loopback IP address (e.g. 127.0.0.1:1085 or [::1]:1085).
func ValidateSocksAddr(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("socks address %q must be host:port: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("socks address %q must bind to a loopback IP (got %q)", addr, host)
	}
	if _, err := strconv.ParseUint(portStr, 10, 16); err != nil {
		return fmt.Errorf("socks address %q has invalid port %q: %w", addr, portStr, err)
	}
	return nil
}

// EnableSocks starts a loopback-only RFC 1928 SOCKS5 listener that multiplexes
// TCP connections across all dialable ZT services tracked by this interceptor.
func (p *interceptor) EnableSocks(addr string) error {
	if err := ValidateSocksAddr(addr); err != nil {
		return err
	}

	p.lock.Lock()
	if p.socksListener != nil {
		existing := p.socksListener.Addr().String()
		p.lock.Unlock()
		return fmt.Errorf("socks5 listener already enabled on %s", existing)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		p.lock.Unlock()
		return fmt.Errorf("failed to listen for socks5 on %s: %w", addr, err)
	}
	p.socksListener = ln
	p.lock.Unlock()

	pfxlog.Logger().WithField("addr", ln.Addr().String()).Info("socks5 proxy is listening")
	go p.serveSocks(ln)
	return nil
}

// SocksAddr returns the active SOCKS5 listener address, or nil if disabled.
func (p *interceptor) SocksAddr() net.Addr {
	p.lock.Lock()
	defer p.lock.Unlock()
	if p.socksListener == nil {
		return nil
	}
	return p.socksListener.Addr()
}

func (p *interceptor) serveSocks(ln net.Listener) {
	log := pfxlog.Logger().WithField("addr", ln.Addr().String())
	defer log.Info("socks5 proxy stopped")

	var delay time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// transient (e.g. EMFILE): keep the listener, back off briefly
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			log.WithError(err).Errorf("socks5 accept failed, retrying in %v", delay)
			time.Sleep(delay)
			continue
		}
		delay = 0
		go p.handleSocksConn(conn)
	}
}

func (p *interceptor) handleSocksConn(conn net.Conn) {
	handedOff := false
	defer func() {
		if !handedOff {
			_ = conn.Close()
		}
	}()

	log := pfxlog.Logger().WithField("src", conn.RemoteAddr().String())
	_ = conn.SetDeadline(time.Now().Add(socks5HandshakeTimeout))

	host, port, atyp, rep, err := readSocks5Request(conn)
	if err != nil {
		if rep != 0 {
			_ = writeSocks5Reply(conn, rep)
		}
		log.WithError(err).Debug("socks5 handshake failed")
		return
	}

	svc, conns := p.resolveAndTrackSocks(host, port, conn)
	if svc == nil {
		log.WithField("host", host).WithField("port", port).Debug("socks5 target did not match any dialable service")
		_ = writeSocks5Reply(conn, socks5RepHostUnreachable)
		return
	}
	if svc.FabricProvider == nil {
		log.WithField("service", svc.GetName()).Error("socks5 target service has nil fabric provider")
		_ = writeSocks5Reply(conn, socks5RepGeneralFailure)
		return
	}
	defer conns.remove(conn)

	if err := writeSocks5Reply(conn, socks5RepSucceeded); err != nil {
		log.WithError(err).WithField("service", svc.GetName()).Debug("failed to write socks5 reply")
		return
	}
	_ = conn.SetDeadline(time.Time{})

	var dstHostname, dstIp string
	if atyp == socks5AtypDomain {
		dstHostname = host
	} else {
		dstIp = host
	}
	sourceAddr := svc.GetSourceAddr(conn.RemoteAddr(), conn.LocalAddr())
	appInfo := tunnel.GetAppInfo("tcp", dstHostname, dstIp, strconv.Itoa(int(port)), sourceAddr)
	identity := svc.GetDialIdentity(conn.RemoteAddr(), conn.LocalAddr())

	handedOff = true
	tunnel.DialAndRun(svc.FabricProvider, svc, identity, conn, appInfo, true)
}

func readSocks5Request(conn net.Conn) (host string, port uint16, atyp byte, rep byte, err error) {
	// RFC 1928 §3: method selection greeting.
	var hdr [2]byte
	if _, err = io.ReadFull(conn, hdr[:]); err != nil {
		return "", 0, 0, 0, err
	}
	if hdr[0] != socks5Version {
		return "", 0, 0, 0, fmt.Errorf("unsupported socks version %d", hdr[0])
	}
	nMethods := int(hdr[1])
	if nMethods == 0 {
		_, _ = conn.Write([]byte{socks5Version, socks5AuthNoAccept})
		return "", 0, 0, 0, errors.New("socks5 client offered no auth methods")
	}
	var methodsBuf [255]byte
	methods := methodsBuf[:nMethods]
	if _, err = io.ReadFull(conn, methods); err != nil {
		return "", 0, 0, 0, err
	}
	hasNoAuth := false
	for _, m := range methods {
		if m == socks5AuthNone {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		_, _ = conn.Write([]byte{socks5Version, socks5AuthNoAccept})
		return "", 0, 0, 0, errors.New("socks5 client did not offer NO AUTH (0x00)")
	}
	if _, err = conn.Write([]byte{socks5Version, socks5AuthNone}); err != nil {
		return "", 0, 0, 0, err
	}

	// RFC 1928 §4: CONNECT request.
	var req [4]byte
	if _, err = io.ReadFull(conn, req[:]); err != nil {
		return "", 0, 0, 0, err
	}
	if req[0] != socks5Version {
		return "", 0, 0, 0, fmt.Errorf("unsupported socks request version %d", req[0])
	}
	if req[1] != socks5CmdConnect {
		return "", 0, 0, socks5RepCommandNotSupported, fmt.Errorf("unsupported socks5 command %d", req[1])
	}

	atyp = req[3]
	switch atyp {
	case socks5AtypIPv4:
		var ipBuf [4]byte
		if _, err = io.ReadFull(conn, ipBuf[:]); err != nil {
			return "", 0, atyp, 0, err
		}
		host = net.IP(ipBuf[:]).String()
	case socks5AtypDomain:
		var lenBuf [1]byte
		if _, err = io.ReadFull(conn, lenBuf[:]); err != nil {
			return "", 0, atyp, 0, err
		}
		domainLen := int(lenBuf[0])
		if domainLen == 0 {
			return "", 0, atyp, socks5RepHostUnreachable, errors.New("empty socks5 domain name")
		}
		var domainBuf [255]byte
		if _, err = io.ReadFull(conn, domainBuf[:domainLen]); err != nil {
			return "", 0, atyp, 0, err
		}
		host = string(domainBuf[:domainLen])
	default:
		return "", 0, atyp, socks5RepAddrTypeNotSupported, fmt.Errorf("unsupported socks5 address type %d", atyp)
	}

	var portBuf [2]byte
	if _, err = io.ReadFull(conn, portBuf[:]); err != nil {
		return "", 0, atyp, 0, err
	}
	port = binary.BigEndian.Uint16(portBuf[:])
	return host, port, atyp, socks5RepSucceeded, nil
}

func writeSocks5Reply(conn net.Conn, rep byte) error {
	reply := [10]byte{socks5Version, rep, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0}
	_, err := conn.Write(reply[:])
	return err
}

func (p *interceptor) resolveAndTrackSocks(host string, port uint16, conn net.Conn) (*entities.Service, *connSet) {
	p.lock.Lock()
	defer p.lock.Unlock()

	svc := p.resolveServiceLocked(host, port)
	if svc == nil || svc.FabricProvider == nil {
		return svc, nil
	}
	key := strings.ToLower(svc.GetName())
	if p.socksConns == nil {
		p.socksConns = map[string]*connSet{}
	}
	cs := p.socksConns[key]
	if cs == nil {
		cs = newConnSet()
		p.socksConns[key] = cs
	}
	if !cs.add(conn) {
		return nil, nil
	}
	return svc, cs
}

func (p *interceptor) resolveService(host string, port uint16) *entities.Service {
	p.lock.Lock()
	defer p.lock.Unlock()
	return p.resolveServiceLocked(host, port)
}

func (p *interceptor) resolveServiceLocked(host string, port uint16) *entities.Service {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return nil
	}

	// 1. Exact lowercase service name match.
	if svc, ok := p.dialable[h]; ok {
		return svc
	}

	// 2. Strip .zt suffix and apply org-scoped shorthand rules.
	if base := strings.TrimSuffix(h, ".zt"); base != "" {
		if base != h {
			if svc, ok := p.dialable[base]; ok {
				return svc
			}
		}
		if port == 22 && !strings.Contains(base, ".") {
			if svc := p.lookupOrgScoped("ssh." + base); svc != nil {
				return svc
			}
		}
		if strings.HasPrefix(base, "ssh.") && len(base) > len("ssh.") && strings.Count(base, ".") == 1 {
			if svc := p.lookupOrgScoped(base); svc != nil {
				return svc
			}
		}
		if !strings.Contains(base, ".") {
			if svc := p.lookupOrgScoped(base); svc != nil {
				return svc
			}
		}
	}

	// 3. Exact hostname/IP match against InterceptV1Config addresses.
	var matchedName string
	var matchedSvc *entities.Service
	for name, svc := range p.dialable {
		if svc.InterceptV1Config == nil {
			continue
		}
		if !interceptMatchesHostPort(svc.InterceptV1Config, h, port) {
			continue
		}
		if matchedSvc == nil || name < matchedName {
			matchedName = name
			matchedSvc = svc
		}
	}
	return matchedSvc
}

// lookupOrgScoped prefers "<prefix>.hanzo", otherwise returns the unique
// single-org "<prefix>.<org>" service in p.dialable (caller must hold p.lock).
func (p *interceptor) lookupOrgScoped(prefix string) *entities.Service {
	if svc, ok := p.dialable[prefix+".hanzo"]; ok {
		return svc
	}
	dotPrefix := prefix + "."
	var match *entities.Service
	for name, svc := range p.dialable {
		if !strings.HasPrefix(name, dotPrefix) {
			continue
		}
		if rest := name[len(dotPrefix):]; rest == "" || strings.Contains(rest, ".") {
			continue
		}
		if match != nil {
			return nil
		}
		match = svc
	}
	return match
}

func interceptMatchesHostPort(cfg *entities.InterceptV1Config, host string, port uint16) bool {
	matchedHost := false
	for _, addr := range cfg.Addresses {
		if strings.TrimSuffix(strings.ToLower(strings.TrimSpace(addr)), ".") == host {
			matchedHost = true
			break
		}
	}
	if !matchedHost {
		return false
	}
	if len(cfg.PortRanges) == 0 || port == 0 {
		return true
	}
	for _, pr := range cfg.PortRanges {
		if pr != nil && port >= pr.Low && port <= pr.High {
			return true
		}
	}
	return false
}
