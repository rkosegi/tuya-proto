/*
Copyright 2026 Richard Kosegi

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package client

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rkosegi/tuya-proto/dto"
	"github.com/rkosegi/tuya-proto/proto"
)

// BlockingClient is using blocking I/O to talk to device
type BlockingClient interface {
	io.Closer
	Read(dest any) error
	// Send sends one message of given CmdId.
	// Payload is serialized to JSON if it's not a string.
	Send(cmd proto.CmdIdType, obj any) error

	// Connect connects to the device and perform handshake if needed
	Connect() error
	IsConnected() bool
	Stats() dto.ProtoStats
}

type clientImpl struct {
	l    *slog.Logger
	to   time.Duration
	rto  time.Duration
	wto  time.Duration
	conn net.Conn
	r    *bufio.Reader
	// serializes writes, so Send can be called from multiple goroutines (e.g. heartbeat and user commands)
	wmu         sync.Mutex
	key         []byte
	origKey     []byte
	mb          proto.MessageBuilder
	seqNo       atomic.Uint32
	ver         proto.Version
	clientNonce []byte
	deviceNonce []byte
	host        string
	port        string
	sentPkts    atomic.Int64
	sentErrs    atomic.Int64
	readPkts    atomic.Int64
	readErrs    atomic.Int64
}

func (c *clientImpl) afterConnect() error {
	var (
		pkt *proto.Packet
		err error
	)
	if c.ver == proto.Version34 || c.ver == proto.Version35 {
		mb := c.mb.(proto.MessageBuilder34)
		c.key = c.origKey
		c.clientNonce = []byte("0123456789abcdef")
		if pkt, err = mb.SessKeyNegStart(c.key, c.clientNonce, c.seqNo.Add(1)); err != nil {
			return err
		}
		c.l.Debug("session negotiation step1")
		if err = c.sendPacket(pkt); err != nil {
			return err
		}
		c.l.Debug("session negotiation step2")
		if err = c.readPacket(pkt); err != nil {
			return err
		}
		c.l.Debug("session negotiation step3")
		// v3.5: decrypted payload is retcode(4) || device nonce(16) || HMAC(32)
		// v3.4: retcode is stripped prior decryption, so payload is device nonce(16) || HMAC(32)
		nonceOff := 0
		if c.ver == proto.Version35 {
			nonceOff = 4
		}
		if len(pkt.DecryptedPayload) < nonceOff+proto.NonceLen {
			return fmt.Errorf("session negotiation response too short: %d bytes", len(pkt.DecryptedPayload))
		}
		c.deviceNonce = pkt.DecryptedPayload[nonceOff : nonceOff+proto.NonceLen]
		if pkt, err = mb.SessKeyNegFinish(c.key, c.deviceNonce, c.seqNo.Add(1)); err != nil {
			return err
		}
		if err = c.sendPacket(pkt); err != nil {
			return err
		}
		if c.key, err = mb.MakeSessionKey(c.clientNonce, c.deviceNonce, c.key); err != nil {
			return err
		}
	}
	return nil
}

func (c *clientImpl) Send(cmd proto.CmdIdType, obj any) error {
	pkt, err := c.mb.RequestAny(c.key, obj, c.seqNo.Add(1), cmd)
	if err != nil {
		return err
	}
	c.l.Debug("payload to send", "cmdId", pkt.CmdId, "payload", string(pkt.DecryptedPayload))
	return c.sendPacket(pkt)
}

func (c *clientImpl) Read(dest any) (err error) {
	pkt := proto.Packet{Version: c.ver}
	if err = c.readPacket(&pkt); err != nil {
		return err
	}
	payload := string(pkt.DecryptedPayload)
	c.l.Debug("payload decoded", "cmdId", pkt.CmdId, "payload", payload)
	if len(payload) == 0 {
		// return immediately, since there will be EOF error
		return nil
	}
	return pkt.GetJsonPayload(dest)
}

func (c *clientImpl) Close() error {
	defer func() {
		c.conn = nil
	}()
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

func (c *clientImpl) sendPacket(pkt *proto.Packet) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(c.wto))
	_, err := c.conn.Write(pkt.Encoded())
	c.sentPkts.Add(1)
	if err != nil {
		c.sentErrs.Add(1)
	}
	return err
}

// readFrame reads exactly one raw packet from connection. Must not be called concurrently.
// Any error returned from here means that connection is no longer usable.
func (c *clientImpl) readFrame() ([]byte, error) {
	_ = c.conn.SetReadDeadline(time.Now().Add(c.rto))
	buf, err := proto.ReadFrame(c.r, c.ver)
	c.readPkts.Add(1)
	if err != nil {
		c.readErrs.Add(1)
	}
	return buf, err
}

// readPacket reads exactly one packet from connection and decodes it.
// Must not be called concurrently.
func (c *clientImpl) readPacket(pkt *proto.Packet) error {
	buf, err := c.readFrame()
	if err != nil {
		return err
	}
	return pkt.Decode(buf, c.key)
}

type Opt func(*clientImpl)

func WithTimeout(t time.Duration) Opt {
	return func(c *clientImpl) {
		c.to = t
	}
}

func WithReadTimeout(t time.Duration) Opt {
	return func(c *clientImpl) {
		c.rto = t
	}
}

func WithWriteTimeout(t time.Duration) Opt {
	return func(c *clientImpl) {
		c.wto = t
	}
}

func WithLogger(l *slog.Logger) Opt {
	return func(c *clientImpl) {
		c.l = l
	}
}

func (c *clientImpl) IsConnected() bool {
	return c.conn != nil // TODO
}

func NewBlockingClient(ver proto.Version, addr string, key []byte, opts ...Opt) BlockingClient {
	c := &clientImpl{
		ver:     ver,
		key:     key,
		origKey: key,
		mb:      proto.NewBuilder(ver),
	}

	for _, opt := range append([]Opt{
		WithLogger(slog.Default()),
		WithTimeout(time.Second * 10),
		WithReadTimeout(time.Second * 10),
		WithWriteTimeout(time.Second * 10),
	}, opts...) {
		opt(c)
	}
	var err error
	if c.host, c.port, err = net.SplitHostPort(addr); err != nil {
		c.host = addr
		c.port = "6668"
	}

	return c
}

func (c *clientImpl) Connect() error {
	c.l.Debug("connecting", "host", c.host, "port", c.port)
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(c.host, c.port), c.to)
	if err != nil {
		return err
	}
	c.conn = conn
	c.r = bufio.NewReader(conn)
	return c.afterConnect()
}

func (c *clientImpl) Stats() dto.ProtoStats {
	return dto.ProtoStats{
		SentPkts: c.sentPkts.Load(),
		SentErrs: c.sentErrs.Load(),
		ReadPkts: c.readPkts.Load(),
		ReadErrs: c.readErrs.Load(),
	}
}
