package main

import (
	"strings"
	"testing"

	"homelab-agent/internal/config"
)

// TestParseRemoteFastTailscaleSection verifies the fast-script TS section is
// captured and parsed end to end: marker recognition, JSON capture, and the
// telemetry fields the dashboard reads.
func TestParseRemoteFastTailscaleSection(t *testing.T) {
	site := &config.SiteConfig{}
	raw := strings.Join([]string{
		"===SYS===",
		"OS|OpenWrt SNAPSHOT r39220",
		"===TS===",
		`{"Version":"1.106.5-1 (OpenWrt)","BackendState":"Running","Self":{"TailscaleIPs":["100.84.228.28"]},"Peer":{"node1:abc":{"Online":true,"CurAddr":"1.2.3.4:5678"}}}`,
		"===UBUS===",
		"{}",
	}, "\n")
	d := parseRemoteFast(raw, site)
	if !d.tsOK {
		t.Fatalf("tsOK false; tsJSON=%q", d.tsJSON)
	}
	ts := parseTailscaleJSON([]byte(d.tsJSON))
	if !ts.Online || ts.Version == "" || ts.IP != "100.84.228.28" || ts.DirectPeers != 1 {
		t.Fatalf("parsed %+v", ts)
	}
}

// TestGatewayFastScriptTSSectionTerminatesLine guards the line that carries the
// tailscale JSON: tr -d '\n' removes the trailing newline, so the pipeline must
// end with an explicit echo or the next section marker gets glued onto the JSON
// and every section after it is misfiled.
func TestGatewayFastScriptTSSectionTerminatesLine(t *testing.T) {
	script := gatewayFastScript(&config.SiteConfig{})
	if !strings.Contains(script, "head -c 65536; echo\n") {
		t.Fatal("TS section must terminate its output line before the next marker")
	}
}

// TestApplyRemoteSystemRepeatedSnapshotKeepsCPU guards the shared-cache CPU
// path: the remote fast snapshot is served to several readers within its TTL,
// and readers that see unchanged counters must repeat the last valid
// measurement instead of reporting nil.
func TestApplyRemoteSystemRepeatedSnapshotKeepsCPU(t *testing.T) {
	a := &Agent{}
	d1 := &remoteFastData{
		cpuTotal: []uint64{1000, 300, 250, 260, 190},
		cpuIdle:  []uint64{100, 50, 40, 45, 30},
	}
	d2 := &remoteFastData{
		cpuTotal: []uint64{1100, 330, 275, 285, 205},
		cpuIdle:  []uint64{105, 55, 44, 49, 32},
	}
	var baseline, first, second SystemTelemetry
	applyRemoteSystem(a, &baseline, d1)
	if baseline.CPUPct != nil {
		t.Fatal("the first-ever snapshot has no prior counters and must only baseline")
	}
	applyRemoteSystem(a, &first, d2)
	if first.CPUPct == nil {
		t.Fatal("advanced snapshot produced no CPU measurement")
	}
	// Same cached snapshot served to a second reader: repeat, never nil.
	applyRemoteSystem(a, &second, d2)
	if second.CPUPct == nil {
		t.Fatal("repeated snapshot reported absence instead of the last measurement")
	}
	if *second.CPUPct != *first.CPUPct {
		t.Fatalf("repeated snapshot changed value: %v vs %v", *second.CPUPct, *first.CPUPct)
	}
	for i := range second.CPUCores {
		if second.CPUCores[i] == nil || *second.CPUCores[i] != *first.CPUCores[i] {
			t.Fatalf("core %d repeated mismatch: %v vs %v", i, second.CPUCores[i], first.CPUCores[i])
		}
	}
	// A gateway counter reset must drop the cached measurement, not repeat it.
	reset := &remoteFastData{cpuTotal: []uint64{10, 3, 2, 2, 1}, cpuIdle: []uint64{1, 1, 1, 1, 1}}
	var third SystemTelemetry
	applyRemoteSystem(a, &third, reset)
	if third.CPUPct != nil {
		t.Fatalf("counter reset repeated a stale measurement: %v", *third.CPUPct)
	}
}
