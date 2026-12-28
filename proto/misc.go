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
	"encoding/json"
)

// SetJsonPayload takes object and try to serialize it as JSON and put into packet.
func (p *Packet) SetJsonPayload(payload any) {
	w := bytes.Buffer{}
	enc := json.NewEncoder(&w)
	enc.SetIndent("", "")
	_ = enc.Encode(payload)
	p.DecryptedPayload = bytes.TrimSpace(w.Bytes())
}

// GetJsonPayload takes decrypted data and try to deserialize them into provided pointer type.
// Packet must be decrypted first.
func (p *Packet) GetJsonPayload(payload any) error {
	// Payload sent by device may be prefixed by return code and/or protocol version header, in this order:
	// v3.4: return code is outside of encrypted data, so plaintext is
	//       3.4\0\0\0\0\0\0\x9b\xe9\0\0\0\x01{"protocol":4,"t":418,"data":{"dps":{"1":false}}}
	// v3.5: return code is part of encrypted data, so plaintext is
	//       \0\0\0\0 3.5\0\0\0\0\0\0\x0e\x0f\0\0\0\x01{"protocol":4,"t":1798459363,"data":{"dps":{"18":27}}}
	data := p.DecryptedPayload
	// trim return code if present in payload sent by device
	if p.DeviceOriginated && len(data) >= uint32Size && bytes.HasPrefix(data, []byte{0, 0, 0}) {
		data = data[uint32Size:]
	}
	// trim version header ("3.x" followed by 12 bytes)
	if bytes.HasPrefix(data, []byte(p.Version.String())) && len(data) >= versionHeaderLen {
		data = data[versionHeaderLen:]
	}
	// nothing to decode, e.g. ACK to CONTROL_NEW, which only carries return code
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	return json.NewDecoder(bytes.NewBuffer(data)).Decode(payload)
}

// commands which are sent without protocol version header in v3.4+
// https://github.com/jasonacox/tinytuya/blob/master/tinytuya/core/const.py (NO_PROTOCOL_HEADER_CMDS)
var noVersionHeaderCmds = map[CmdIdType]bool{
	CmdIdTypeDpQuery:          true,
	CmdIdTypeDpQueryNew:       true,
	CmdIdTypeDpRefresh:        true,
	CmdIdTypeHeartBeat:        true,
	CmdIdTypeSessKeyNegStart:  true,
	CmdIdTypeSessKeyNegResult: true,
	CmdIdTypeSessKeyNegFinish: true,
	CmdIdTypeLANExtStream:     true,
}

// withVersionHeader prepends protocol version header ("3.x" followed by 12 zero bytes) to plaintext payload
// for v3.4 and v3.5 commands that require it (e.g. CONTROL_NEW). Payload that already carries header is left untouched.
func withVersionHeader(ver Version, cmdId CmdIdType, payload []byte) []byte {
	if ver != Version34 && ver != Version35 {
		return payload
	}
	if noVersionHeaderCmds[cmdId] {
		return payload
	}
	vs := []byte(ver.String())
	if bytes.HasPrefix(payload, vs) {
		return payload
	}
	out := make([]byte, 0, versionHeaderLen+len(payload))
	out = append(out, vs...)
	out = append(out, make([]byte, versionHeaderLen-len(vs))...)
	return append(out, payload...)
}

// UdpKey gets a key used to encrypt UDP broadcast packets
func UdpKey() []byte {
	return udpKey
}

func uint32AsBEBytes(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}
