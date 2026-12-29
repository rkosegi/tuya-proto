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
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rkosegi/tuya-proto/dto"
	"github.com/rkosegi/tuya-proto/proto"
)

var (
	ErrNotConnected   = errors.New("session is not connected")
	ErrAlreadyStarted = errors.New("session has already been started")
)

// Session is long-running connection to single device.
// It keeps connection alive using heartbeats and transparently reconnects (including session key negotiation
// for v3.4+) when connection is lost or device stops responding.
//
// All packets received from device, except heartbeat replies, are delivered via Packets channel. This includes
// ACKs to commands (e.g. empty CONTROL_NEW), replies to queries and unsolicited STATUS (8) updates,
// such as when relay is toggled by physical button.
type Session interface {
	// Run connects to device and keeps session alive until ctx is cancelled.
	// It blocks and always returns non-nil error (ctx.Err() upon cancellation).
	// Packets channel is closed when Run returns. Run can only be called once.
	Run(ctx context.Context) error

	// Send sends one message of given CmdId over current connection.
	// Payload is serialized to JSON if it's not a string or []byte.
	// Returns ErrNotConnected when session is (re)connecting.
	// Safe to call from multiple goroutines.
	Send(cmd proto.CmdIdType, obj any) error

	// Packets returns channel of decoded packets received from device.
	// Consumer must read from it continuously, otherwise reading from connection stalls.
	Packets() <-chan *proto.Packet

	// Connected returns true if session is currently established.
	Connected() bool

	// Stats returns protocol statistics accumulated over all connections.
	Stats() dto.ProtoStats
}

type sessionImpl struct {
	l          *slog.Logger
	ver        proto.Version
	addr       string
	key        []byte
	deviceId   string
	hbInterval time.Duration
	hbTimeout  time.Duration
	minBackoff time.Duration
	maxBackoff time.Duration
	clientOpts []Opt
	onConnect  func(ctx context.Context, s Session)
	packets    chan *proto.Packet

	started atomic.Bool
	hbSent  atomic.Int64
	hbRecv  atomic.Int64
	mu      sync.RWMutex
	cur     *clientImpl
	// stats of previous connections
	stats dto.ProtoStats
}

type SessionOpt func(*sessionImpl)

// WithHeartbeatInterval sets how often heartbeat is sent. Default is 10s.
// Devices usually drop idle connection after ~30s.
func WithHeartbeatInterval(d time.Duration) SessionOpt {
	return func(s *sessionImpl) {
		s.hbInterval = d
	}
}

// WithHeartbeatTimeout sets for how long can connection stay silent (no packet received, including heartbeat replies),
// before it's considered dead and session is reconnected. Default is 2.5x heartbeat interval.
func WithHeartbeatTimeout(d time.Duration) SessionOpt {
	return func(s *sessionImpl) {
		s.hbTimeout = d
	}
}

// WithReconnectBackoff sets range of exponential backoff between reconnection attempts. Default is 1s - 1m.
func WithReconnectBackoff(lo, hi time.Duration) SessionOpt {
	return func(s *sessionImpl) {
		s.minBackoff, s.maxBackoff = lo, hi
	}
}

// WithDeviceId sets device ID, which is then included in heartbeat payload as gwId/devId (like tinytuya does).
// When not set, heartbeat payload is empty JSON object (like tuyapi does).
func WithDeviceId(id string) SessionOpt {
	return func(s *sessionImpl) {
		s.deviceId = id
	}
}

// WithOnConnect sets callback which is invoked (in its own goroutine) every time session is (re)established.
// Typical use is to query current DPs, since updates could have been missed while disconnected.
// ctx is cancelled once this connection is lost.
func WithOnConnect(fn func(ctx context.Context, s Session)) SessionOpt {
	return func(s *sessionImpl) {
		s.onConnect = fn
	}
}

// WithSessionLogger sets logger used by session and underlying clients.
func WithSessionLogger(l *slog.Logger) SessionOpt {
	return func(s *sessionImpl) {
		s.l = l
	}
}

// WithClientOpts passes options to underlying client, such as WithTimeout (dial timeout) or WithWriteTimeout.
// Read timeout is always set to heartbeat timeout.
func WithClientOpts(opts ...Opt) SessionOpt {
	return func(s *sessionImpl) {
		s.clientOpts = append(s.clientOpts, opts...)
	}
}

// NewSession creates new long-running session to device at given address. Call Run to start it.
func NewSession(ver proto.Version, addr string, key []byte, opts ...SessionOpt) Session {
	s := &sessionImpl{
		l:          slog.Default(),
		ver:        ver,
		addr:       addr,
		key:        key,
		hbInterval: 10 * time.Second,
		minBackoff: time.Second,
		maxBackoff: time.Minute,
		packets:    make(chan *proto.Packet, 32),
	}
	for _, opt := range opts {
		opt(s)
	}
	if s.hbTimeout == 0 {
		s.hbTimeout = s.hbInterval * 5 / 2
	}
	return s
}

func (s *sessionImpl) Packets() <-chan *proto.Packet {
	return s.packets
}

func (s *sessionImpl) Connected() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cur != nil
}

func (s *sessionImpl) Stats() dto.ProtoStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := s.stats
	if s.cur != nil {
		addStats(&st, s.cur.Stats())
	}
	st.HeartbeatsSent = s.hbSent.Load()
	st.HeartbeatsReceived = s.hbRecv.Load()
	return st
}

func addStats(dst *dto.ProtoStats, src dto.ProtoStats) {
	dst.SentPkts += src.SentPkts
	dst.SentErrs += src.SentErrs
	dst.ReadPkts += src.ReadPkts
	dst.ReadErrs += src.ReadErrs
}

func (s *sessionImpl) Send(cmd proto.CmdIdType, obj any) error {
	s.mu.RLock()
	c := s.cur
	s.mu.RUnlock()
	if c == nil {
		return ErrNotConnected
	}
	return c.Send(cmd, obj)
}

func (s *sessionImpl) Run(ctx context.Context) error {
	if !s.started.CompareAndSwap(false, true) {
		return ErrAlreadyStarted
	}
	defer close(s.packets)
	backoff := s.minBackoff
	for {
		start := time.Now()
		err := s.runOnce(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// connection was healthy for a while, so this is not a reconnect storm: start over with short delay
		if time.Since(start) > s.hbTimeout {
			backoff = s.minBackoff
		}
		s.l.Warn("session lost, reconnecting", "addr", s.addr, "err", err, "retryIn", backoff)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, s.maxBackoff)
	}
}

// runOnce connects, performs handshake and serves connection until it fails or ctx is canceled.
func (s *sessionImpl) runOnce(ctx context.Context) error {
	c := NewBlockingClient(s.ver, s.addr, s.key,
		append([]Opt{WithLogger(s.l)}, append(s.clientOpts, WithReadTimeout(s.hbTimeout))...)...).(*clientImpl)
	// connect is bounded by dial/read/write timeouts, it does not observe ctx
	if err := c.Connect(); err != nil {
		if c.conn != nil {
			_ = c.conn.Close()
		}
		s.collectStats(c)
		return err
	}
	s.l.Debug("session established", "addr", s.addr)

	s.mu.Lock()
	s.cur = c
	s.mu.Unlock()

	cctx, cancel := context.WithCancel(ctx)
	var (
		wg       sync.WaitGroup
		once     sync.Once
		firstErr error
	)
	fail := func(err error) {
		once.Do(func() {
			firstErr = err
			cancel()
			// unblocks readLoop. Do not use c.Close(), it resets c.conn, which is still used by other goroutines.
			_ = c.conn.Close()
		})
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		fail(s.readLoop(cctx, c))
	}()
	go func() {
		defer wg.Done()
		fail(s.heartbeatLoop(cctx, c))
	}()
	if s.onConnect != nil {
		go s.onConnect(cctx, s)
	}
	<-cctx.Done()
	fail(ctx.Err())
	wg.Wait()

	s.mu.Lock()
	s.cur = nil
	s.mu.Unlock()
	s.collectStats(c)
	return firstErr
}

func (s *sessionImpl) collectStats(c *clientImpl) {
	s.mu.Lock()
	defer s.mu.Unlock()
	addStats(&s.stats, c.Stats())
}

// readLoop is the only reader of connection. Read deadline (heartbeat timeout) detects dead connection,
// since device replies to every heartbeat.
func (s *sessionImpl) readLoop(ctx context.Context, c *clientImpl) error {
	for {
		buf, err := c.readFrame()
		if err != nil {
			return err
		}
		pkt := &proto.Packet{Version: s.ver}
		if err = safeDecode(pkt, buf, c.key); err != nil {
			// framing is intact, so connection is still usable, just skip this packet
			s.l.Warn("unable to decode packet, skipping", "err", err)
			continue
		}
		if pkt.CmdId == proto.CmdIdTypeHeartBeat {
			s.hbRecv.Add(1)
			continue
		}
		select {
		case s.packets <- pkt:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (s *sessionImpl) heartbeatLoop(ctx context.Context, c *clientImpl) error {
	t := time.NewTicker(s.hbInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			if err := c.Send(proto.CmdIdTypeHeartBeat, s.heartbeatPayload()); err != nil {
				return err
			}
			s.hbSent.Add(1)
		}
	}
}

func (s *sessionImpl) heartbeatPayload() any {
	if s.deviceId == "" {
		return map[string]any{}
	}
	return map[string]any{"gwId": s.deviceId, "devId": s.deviceId}
}

// safeDecode decodes packet, converting any panic caused by malformed packet into error,
// so that single bad packet can't crash the whole process.
func safeDecode(pkt *proto.Packet, buf, key []byte) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic while decoding packet: %v", r)
		}
	}()
	return pkt.Decode(buf, key)
}
