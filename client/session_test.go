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
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rkosegi/tuya-proto/proto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var fakeLocalKey = []byte("0123456789abcdef")

// fakeDevice is minimal device emulator, which performs session negotiation (v3.4+),
// replies to heartbeats and to CONTROL_NEW with ACK immediately followed by STATUS in single write.
type fakeDevice struct {
	t          *testing.T
	ver        proto.Version
	ln         net.Listener
	conns      atomic.Int32
	heartbeats atomic.Int32
	// when true, device stops replying to anything (but keeps connection open)
	silent atomic.Bool
}

func newFakeDevice(t *testing.T, ver proto.Version) *fakeDevice {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	d := &fakeDevice{t: t, ver: ver, ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			d.conns.Add(1)
			go d.serve(conn)
		}
	}()
	return d
}

func (d *fakeDevice) addr() string {
	return d.ln.Addr().String()
}

func (d *fakeDevice) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	mb := proto.NewBuilder(d.ver)
	key := fakeLocalKey
	var seq uint32 = 100

	read := func() (*proto.Packet, error) {
		buf, err := proto.ReadFrame(r, d.ver)
		if err != nil {
			return nil, err
		}
		pkt := &proto.Packet{Version: d.ver}
		return pkt, pkt.Decode(buf, key)
	}
	reply := func(cmd proto.CmdIdType, payload string) []byte {
		seq++
		pkt, err := mb.ResponseAny(key, payload, seq, cmd)
		if err != nil {
			d.t.Error(err)
		}
		return pkt.Encoded()
	}

	if d.ver == proto.Version34 || d.ver == proto.Version35 {
		mb34 := mb.(proto.MessageBuilder34)
		devNonce := []byte("fedcba9876543210")
		start, err := read()
		if err != nil {
			return
		}
		clientNonce := start.DecryptedPayload
		res, err := mb34.SessKeyNegResult(key, devNonce, clientNonce, seq)
		if err != nil {
			d.t.Error(err)
			return
		}
		_, _ = conn.Write(res.Encoded())
		if _, err = read(); err != nil {
			return
		}
		if key, err = mb34.MakeSessionKey(clientNonce, devNonce, key); err != nil {
			d.t.Error(err)
			return
		}
	}

	for {
		pkt, err := read()
		if err != nil {
			return
		}
		if d.silent.Load() {
			continue
		}
		switch pkt.CmdId {
		case proto.CmdIdTypeHeartBeat:
			d.heartbeats.Add(1)
			_, _ = conn.Write(reply(proto.CmdIdTypeHeartBeat, ""))
		case proto.CmdIdTypeControlNew:
			// ACK and STATUS coalesced into single TCP write
			out := append(reply(proto.CmdIdTypeControlNew, ""), reply(proto.CmdIdTypeStatus, `{"dps":{"1":true}}`)...)
			_, _ = conn.Write(out)
		}
	}
}

func startSession(t *testing.T, d *fakeDevice, opts ...SessionOpt) (Session, context.CancelFunc, chan error) {
	s := NewSession(d.ver, d.addr(), fakeLocalKey, append([]SessionOpt{
		WithHeartbeatInterval(50 * time.Millisecond),
		WithHeartbeatTimeout(200 * time.Millisecond),
		WithReconnectBackoff(10*time.Millisecond, 50*time.Millisecond),
	}, opts...)...)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	t.Cleanup(cancel)
	return s, cancel, done
}

func TestSession(t *testing.T) {
	for _, ver := range []proto.Version{proto.Version31, proto.Version34, proto.Version35} {
		t.Run(ver.String(), func(t *testing.T) {
			t.Run("heartbeat and command", func(t *testing.T) {
				d := newFakeDevice(t, ver)
				s, cancel, done := startSession(t, d)
				require.Eventually(t, s.Connected, time.Second, 5*time.Millisecond)

				// heartbeats are sent periodically, their replies are not delivered to consumer
				require.Eventually(t, func() bool { return d.heartbeats.Load() >= 3 }, time.Second, 5*time.Millisecond)
				assert.Len(t, s.Packets(), 0)

				require.NoError(t, s.Send(proto.CmdIdTypeControlNew, `{"protocol":5,"t":1,"data":{"dps":{"1":true}}}`))
				ack := <-s.Packets()
				assert.Equal(t, proto.CmdIdTypeControlNew, ack.CmdId)
				status := <-s.Packets()
				assert.Equal(t, proto.CmdIdTypeStatus, status.CmdId)
				var m map[string]any
				require.NoError(t, status.GetJsonPayload(&m))
				assert.Equal(t, true, m["dps"].(map[string]any)["1"])

				assert.Equal(t, int32(1), d.conns.Load())
				cancel()
				assert.ErrorIs(t, <-done, context.Canceled)
				// channel is closed once Run returns
				_, ok := <-s.Packets()
				assert.False(t, ok)
				assert.False(t, s.Connected())
				assert.ErrorIs(t, s.Send(proto.CmdIdTypeHeartBeat, "{}"), ErrNotConnected)
				st := s.Stats()
				assert.Positive(t, st.SentPkts)
				assert.GreaterOrEqual(t, st.HeartbeatsSent, int64(3))
				// replies are counted, last one might still be in flight when session was cancelled
				assert.GreaterOrEqual(t, st.HeartbeatsReceived, int64(2))
				assert.LessOrEqual(t, st.HeartbeatsReceived, st.HeartbeatsSent)
			})

			t.Run("reconnect when device stops responding", func(t *testing.T) {
				d := newFakeDevice(t, ver)
				var connects atomic.Int32
				s, _, _ := startSession(t, d, WithOnConnect(func(_ context.Context, _ Session) {
					connects.Add(1)
				}))
				require.Eventually(t, s.Connected, time.Second, 5*time.Millisecond)
				d.silent.Store(true)
				require.Eventually(t, func() bool { return d.conns.Load() >= 2 }, 2*time.Second, 5*time.Millisecond)
				d.silent.Store(false)
				require.Eventually(t, s.Connected, time.Second, 5*time.Millisecond)
				require.Eventually(t, func() bool { return connects.Load() >= 2 }, time.Second, 5*time.Millisecond)
			})
		})
	}
}

func TestSessionRunTwice(t *testing.T) {
	d := newFakeDevice(t, proto.Version31)
	s, _, _ := startSession(t, d)
	require.Eventually(t, s.Connected, time.Second, 5*time.Millisecond)
	assert.ErrorIs(t, s.Run(context.Background()), ErrAlreadyStarted)
}

func TestSessionDeviceUnreachable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())

	s := NewSession(proto.Version35, addr, fakeLocalKey, WithReconnectBackoff(10*time.Millisecond, 20*time.Millisecond))
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	err = s.Run(ctx)
	assert.True(t, errors.Is(err, context.DeadlineExceeded))
	assert.False(t, s.Connected())
}
