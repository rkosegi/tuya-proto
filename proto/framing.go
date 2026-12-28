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
	"encoding/binary"
	"fmt"
	"io"
)

const (
	// header(4) + seq(4) + cmd id(4) + len(4)
	prefixLen31 = LenHeaderMark + LenCommonFields
	// header(4) + reserved(2) + seq(4) + cmd id(4) + len(4)
	prefixLen35 = LenHeaderMark + 2 + LenCommonFields
	// MaxDataLength is upper bound of length field accepted by ReadFrame.
	// Real devices send at most few kB, anything bigger means corrupted stream.
	MaxDataLength = 64 * 1024
)

// ReadFrame reads exactly one packet of given protocol version from stream oriented reader (such as TCP connection).
// Returned buffer contains whole packet (header to footer, both inclusive) and can be passed to Packet.Decode.
// TCP does not preserve message boundaries, so single read from socket may contain multiple packets
// (e.g. CONTROL_NEW ACK immediately followed by STATUS) or just part of one; this function handles both cases,
// as long as the same (ideally buffered) reader is used for subsequent calls.
func ReadFrame(r io.Reader, ver Version) ([]byte, error) {
	var (
		prefixLen      int
		expectedHeader uint32
	)
	switch ver {
	case Version31, Version34:
		prefixLen, expectedHeader = prefixLen31, Header31
	case Version35:
		prefixLen, expectedHeader = prefixLen35, Header35
	default:
		return nil, fmt.Errorf("unknown version: %d", ver)
	}
	prefix := make([]byte, prefixLen)
	if _, err := io.ReadFull(r, prefix); err != nil {
		return nil, err
	}
	if header := binary.BigEndian.Uint32(prefix[:LenHeaderMark]); header != expectedHeader {
		return nil, fmt.Errorf("invalid packet header: 0x%x, expected 0x%x", header, expectedHeader)
	}
	dataLen := binary.BigEndian.Uint32(prefix[prefixLen-uint32Size:])
	if dataLen > MaxDataLength {
		return nil, fmt.Errorf("packet data length too big: %d, max %d", dataLen, MaxDataLength)
	}
	// v3.1-3.4: length field covers payload + checksum + footer
	// v3.5: length field covers IV + ciphertext + tag, footer follows
	remaining := int(dataLen)
	if ver == Version35 {
		remaining += LenFooterMark
	}
	buf := make([]byte, prefixLen+remaining)
	copy(buf, prefix)
	if _, err := io.ReadFull(r, buf[prefixLen:]); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return buf, nil
}
