package wss

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/sirupsen/logrus"
)

type connImpl struct {
	ws       *websocket.Conn
	leftover []byte
	log      *logrus.Entry
	cfg      *Config
	mu       sync.Mutex
}

func (self *connImpl) Read(b []byte) (int, error) {
	if len(self.leftover) > 0 {
		n := copy(b, self.leftover)
		if n < len(self.leftover) {
			self.leftover = self.leftover[n:]
		} else {
			self.leftover = nil
		}
		return n, nil
	}

	_, buf, err := self.ws.ReadMessage()
	if err != nil {
		return 0, err
	}

	n := copy(b, buf)
	if n < len(buf) {
		self.leftover = buf[n:]
	} else {
		self.leftover = nil
	}
	return n, nil
}

func (self *connImpl) Write(b []byte) (int, error) {
	self.mu.Lock()
	defer self.mu.Unlock()
	if err := self.ws.WriteMessage(websocket.BinaryMessage, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (self *connImpl) Close() error {
	return self.ws.Close()
}

func (self *connImpl) pinger() {
	var lastResponse atomic.Int64
	lastResponse.Store(time.Now().UnixNano())

	self.ws.SetPongHandler(func(msg string) error {
		self.log.Debugf("connImpl.pongHandler received websocket Pong: %s", msg)
		lastResponse.Store(time.Now().UnixNano())
		return nil
	})

	ticker := time.NewTicker(self.cfg.PingInterval)
	defer ticker.Stop()
	for range ticker.C {
		self.log.Debug("connImpl.pinger sending websocket Ping")
		self.mu.Lock()
		err := self.ws.WriteMessage(websocket.PingMessage, []byte("ztkeepalive"))
		self.mu.Unlock()
		if err != nil {
			self.log.Warnf("connImpl.pinger: %v", err)
			_ = self.ws.Close()
			return
		}
		if time.Since(time.Unix(0, lastResponse.Load())) > self.cfg.PongTimeout {
			self.log.Errorf("connImpl.pinger PongTimeout exceeded, closing WebSocket")
			if err = self.ws.Close(); err != nil {
				self.log.WithError(err).Error("error closing conn after connImpl.pinger PongTimeout exceeded")
			}
			return
		}
	}
}

func (self *connImpl) LocalAddr() net.Addr {
	return self.ws.LocalAddr()
}

func (self *connImpl) RemoteAddr() net.Addr {
	return self.ws.RemoteAddr()
}

func (self *connImpl) SetDeadline(t time.Time) error {
	readErr := self.ws.SetReadDeadline(t)
	writeErr := self.ws.SetWriteDeadline(t)
	if readErr != nil {
		return readErr
	}
	return writeErr
}

func (self *connImpl) SetReadDeadline(t time.Time) error {
	return self.ws.SetReadDeadline(t)
}

func (self *connImpl) SetWriteDeadline(t time.Time) error {
	return self.ws.SetWriteDeadline(t)
}
