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
	// trim leading garbage if data starts with version
	// 3.4            {"protocol":5,"t":1777961007,"data":{"dps":{"1":false}}}
	data := p.DecryptedPayload
	if bytes.Index(p.DecryptedPayload, []byte(p.Version.String())) == 0 && len(data) >= versionHeaderLen {
		data = data[versionHeaderLen:]
	}
	// trim return code if present in payload sent by device
	if p.DeviceOriginated && bytes.Index(data, []byte{0, 0, 0, 0}) == 0 {
		data = data[uint32Size:]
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
