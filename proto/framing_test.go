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

package proto

import (
	"bufio"
	"bytes"
	"io"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
)

func TestReadFrame(t *testing.T) {
	key := []byte("0123456789abcdef")
	for _, ver := range []Version{Version31, Version34, Version35} {
		t.Run(ver.String(), func(t *testing.T) {
			mb := NewBuilder(ver)
			ack, err := mb.ResponseAny(key, "", 5, CmdIdTypeControlNew)
			assert.NoError(t, err)
			status, err := mb.ResponseAny(key, `{"dps":{"1":true}}`, 6, CmdIdTypeStatus)
			assert.NoError(t, err)
			stream := append(ack.Encoded(), status.Encoded()...)

			for name, r := range map[string]io.Reader{
				// both packets delivered by single read
				"coalesced": bytes.NewReader(stream),
				// each read returns single byte, so packets are fragmented
				"fragmented": bufio.NewReader(iotest.OneByteReader(bytes.NewReader(stream))),
			} {
				t.Run(name, func(t *testing.T) {
					f1, err := ReadFrame(r, ver)
					assert.NoError(t, err)
					assert.Equal(t, ack.Encoded(), f1)
					f2, err := ReadFrame(r, ver)
					assert.NoError(t, err)
					assert.Equal(t, status.Encoded(), f2)

					p := &Packet{Version: ver}
					assert.NoError(t, p.Decode(f2, key))
					assert.Equal(t, CmdIdTypeStatus, p.CmdId)

					_, err = ReadFrame(r, ver)
					assert.ErrorIs(t, err, io.EOF)
				})
			}
		})
	}
}

func TestReadFrameInvalid(t *testing.T) {
	t.Run("truncated", func(t *testing.T) {
		pkt, err := NewBuilder35().RequestAny([]byte("0123456789abcdef"), "{}", 1, CmdIdTypeDpQueryNew)
		assert.NoError(t, err)
		buf := pkt.Encoded()
		_, err = ReadFrame(bytes.NewReader(buf[:len(buf)-3]), Version35)
		assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
	})
	t.Run("bad header", func(t *testing.T) {
		_, err := ReadFrame(bytes.NewReader(bytes.Repeat([]byte{1}, 64)), Version34)
		assert.Error(t, err)
	})
	t.Run("too long", func(t *testing.T) {
		_, err := ReadFrame(bytes.NewReader(mustFromHex("000055aa000000010000000dffffffff")), Version34)
		assert.Error(t, err)
	})
	t.Run("unknown version", func(t *testing.T) {
		_, err := ReadFrame(bytes.NewReader(nil), Version(33))
		assert.Error(t, err)
	})
}
