package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fakeHADevices = `{"data":{"devices":[
 {"identifiers":[["xiaomi_home","cn_900000902"]],"name":"outlet","name_by_user":"bedside outlet","area_id":"room1","model":"plug.test"},
 {"identifiers":[["xiaomi_home","cn_blt_fixture01"]],"name":"thermometer","area_id":"room1"},
 {"identifiers":[["xiaomi_home","cn_900000901"]],"name":"gateway"},
 {"identifiers":[["xiaomi_home","us_900000901"]],"name":"wrong-region"},
 {"identifiers":[["other","cn_blt_fixture01"]],"name":"wrong-provider"},
 {"identifiers":[["xiaomi_home","cn_900000903"]],"disabled_by":"user","name":"disabled"},
 {"identifiers":[["xiaomi_home","cn_123456"]],"name":"not-seen"}
]}}`

func fakeHA(t *testing.T, devices string) string {
	t.Helper()
	dir := t.TempDir()
	for file, data := range map[string]string{
		"core.device_registry": devices,
		"core.area_registry":   `{"data":{"areas":[{"area_id":"room1","name":"example room"}]}}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestBluetoothRegistryExactDeviceAndGateway(t *testing.T) {
	s := parseBluetooth(btFixture(t))
	addBluetoothNames(&s, fakeHA(t, fakeHADevices))
	if d := s.Devices[0]; d.Name != "bedside outlet" || d.Model != "plug.test" || d.Room != "example room" || d.Alias != "" {
		t.Fatal(d)
	}
	if d := s.Devices[1]; d.Name != "thermometer" || d.Room != "example room" || d.DID != "blt.fixture01" {
		t.Fatal(d)
	}
	if len(s.Gateways) != 2 || s.Gateways[0].Name != "gateway" || s.Gateways[1].Name != "" || len(s.Devices) != 3 {
		t.Fatal(s)
	}
	payload, err := json.Marshal(s)
	if err != nil || bytes.Contains(payload, []byte("not-seen")) || bytes.Contains(payload, []byte("room1")) {
		t.Fatal("registry metadata escaped the join")
	}
}

func TestBluetoothRegistryIsOptional(t *testing.T) {
	for _, data := range []string{"{", strings.Repeat(" ", 1<<20) + fakeHADevices, `{"data":{"devices":[
 {"identifiers":[["xiaomi_home","cn_900000902"]],"name":"first"},
 {"identifiers":[["xiaomi_home","cn_900000902"]],"name":"second"}]}}`} {
		s := parseBluetooth(btFixture(t))
		addBluetoothNames(&s, fakeHA(t, data))
		if !s.Available || len(s.Devices) != 3 || s.Devices[0].Name != "" || s.Devices[0].RSSI == nil {
			t.Fatal(s)
		}
	}
	dir := fakeHA(t, fakeHADevices)
	if err := os.WriteFile(filepath.Join(dir, "core.area_registry"), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	s := parseBluetooth(btFixture(t))
	addBluetoothNames(&s, dir)
	if s.Devices[1].Name != "thermometer" || s.Devices[1].Room != "" {
		t.Fatal(s.Devices[1])
	}
}
