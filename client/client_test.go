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
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/rkosegi/tuya-proto/dto"
	"github.com/rkosegi/tuya-proto/proto"
	"github.com/stretchr/testify/assert"
)

var (
	device33Host = os.Getenv("DEVICE_33_HOST")
	device33Key  = os.Getenv("DEVICE_33_KEY")
	device34Host = os.Getenv("DEVICE_34_HOST")
	device34Key  = os.Getenv("DEVICE_34_KEY")
	device35Host = os.Getenv("DEVICE_35_HOST")
	device35Key  = os.Getenv("DEVICE_35_KEY")
)

func TestBlocking31(t *testing.T) {
	if device33Host == "" || device33Key == "" {
		t.Skip("Protocol v3.3 device is not configured, skipping")
	}
	c := NewBlockingClient(proto.Version31, device33Host, []byte(device33Key),
		WithTimeout(3*time.Second),
		WithReadTimeout(30*time.Second),
		WithWriteTimeout(10*time.Second))
	err := c.Connect()
	assert.NoError(t, err)
	assert.NotNil(t, c)

	err = c.Send(proto.CmdIdTypeDpQuery, map[string]any{})
	assert.NoError(t, err)

	var out dto.DpQueryResponse
	err = c.Read(&out)
	assert.NoError(t, err)

	t.Log(out)

	assert.NoError(t, c.Close())
}

func TestBlocking34(t *testing.T) {
	if device34Host == "" || device34Key == "" {
		t.Skip("Protocol v3.4 device is not configured, skipping")
	}
	c := NewBlockingClient(proto.Version34, device34Host, []byte(device34Key),
		WithTimeout(10*time.Second),
		WithReadTimeout(30*time.Second),
		WithWriteTimeout(10*time.Second))
	err := c.Connect()
	assert.NoError(t, err)
	assert.NotNil(t, c)
	if err != nil {
		t.Fatal(err)
	}
	err = c.Send(proto.CmdIdTypeDpQueryNew, make(map[string]any))
	assert.NoError(t, err)

	var out dto.DpQueryResponse
	err = c.Read(&out)
	assert.NoError(t, err)

	t.Log(out)

	assert.NoError(t, c.Close())
}

func TestBlocking35(t *testing.T) {
	if device35Host == "" || device35Key == "" {
		t.Skipf("Protocol v3.5 device is not configured, skipping")
	}
	l := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c := NewBlockingClient(proto.Version35, device35Host, []byte(device35Key),
		WithLogger(l),
		WithTimeout(10*time.Second),
		WithReadTimeout(30*time.Second),
		WithWriteTimeout(10*time.Second))
	err := c.Connect()
	assert.NoError(t, err)
	assert.NotNil(t, c)
	if err != nil {
		t.Fatal(err)
	}
	err = c.Send(proto.CmdIdTypeDpQueryNew, map[string]any{})
	assert.NoError(t, err)

	var out dto.DpQueryResponse
	err = c.Read(&out)
	assert.NoError(t, err)

	t.Log(out)

	assert.NoError(t, c.Close())
}
