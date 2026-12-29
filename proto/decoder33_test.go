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
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// encode33 builds v3.1-3.3 packet with given raw payload (everything between length field and CRC).
func encode33(seq uint32, cmd CmdIdType, payload []byte) []byte {
	p := &Packet{Header: Header31, SeqNo: seq, CmdId: cmd, EncryptedPayload: payload,
		DataLength: uint32(len(payload) + uint32Size + LenFooterMark)}
	var buf []byte
	buf = binary.BigEndian.AppendUint32(buf, p.Header)
	buf = binary.BigEndian.AppendUint32(buf, p.SeqNo)
	buf = binary.BigEndian.AppendUint32(buf, uint32(p.CmdId))
	buf = binary.BigEndian.AppendUint32(buf, p.DataLength)
	buf = append(buf, payload...)
	buf = binary.BigEndian.AppendUint32(buf, p.computeCrc32())
	return binary.BigEndian.AppendUint32(buf, Footer31)
}

// Status update pushed by v3.3 device: return code || "3.3" + 12 bytes (plain text) || AES-ECB ciphertext
func TestDecode33StatusPush(t *testing.T) {
	key := []byte("0123456789abcdef")
	json := `{"devId":"bf27c19ef5c8278ad83tbh","dps":{"1":true}}`
	ct, err := encryptAESECB(key, []byte(json), true)
	require.NoError(t, err)
	require.Len(t, ct, 64)
	payload := append([]byte{0, 0, 0, 0}, []byte("3.3\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01")...)
	payload = append(payload, ct...)

	pkt := &Packet{Version: Version31}
	require.NoError(t, pkt.Decode(encode33(7, CmdIdTypeStatus, payload), key))
	assert.Equal(t, CmdIdTypeStatus, pkt.CmdId)
	assert.True(t, pkt.ChecksumValid)
	assert.Equal(t, []byte(json), pkt.DecryptedPayload)

	var m map[string]any
	require.NoError(t, pkt.GetJsonPayload(&m))
	assert.Equal(t, true, m["dps"].(map[string]any)["1"])
}

// Malformed packets must result in error, never panic
func TestDecode31Malformed(t *testing.T) {
	key := []byte("0123456789abcdef")
	cases := map[string][]byte{
		// what crashed exporter: 63 bytes of "ciphertext" after return code
		"ciphertext not multiple of block size": append([]byte{0, 0, 0, 0}, bytes.Repeat([]byte{0xab}, 63)...),
		"wrong key (bad padding)":               append([]byte{0, 0, 0, 0}, bytes.Repeat([]byte{0xab}, 32)...),
		"only return code":                      {0, 0, 0, 0},
		"empty":                                 {},
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			pkt := &Packet{Version: Version31}
			assert.NotPanics(t, func() {
				_ = pkt.Decode(encode33(1, CmdIdTypeStatus, payload), key)
			})
		})
	}
	t.Run("errors", func(t *testing.T) {
		pkt := &Packet{Version: Version31}
		assert.Error(t, pkt.Decode(encode33(1, CmdIdTypeStatus, cases["ciphertext not multiple of block size"]), key))
		assert.Error(t, pkt.Decode(encode33(1, CmdIdTypeStatus, cases["wrong key (bad padding)"]), key))
	})
	t.Run("data length too small", func(t *testing.T) {
		buf := mustFromHex("000055aa00000001000000080000000200000000000000000000aa55")
		for _, ver := range []Version{Version31, Version34} {
			pkt := &Packet{Version: ver}
			assert.NotPanics(t, func() {
				assert.Error(t, pkt.Decode(buf, key))
			})
		}
	})
}

func TestUnpadPKCS7(t *testing.T) {
	out, err := unpadPKCS7([]byte("abc\x02\x02"))
	assert.NoError(t, err)
	assert.Equal(t, []byte("abc"), out)
	for _, in := range [][]byte{nil, []byte("abc\x00"), []byte("abc\x11"), []byte("\x05")} {
		_, err = unpadPKCS7(in)
		assert.Error(t, err, "%q", in)
	}
}
