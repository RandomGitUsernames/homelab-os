package main

import (
	"context"
	"fmt"
	"homelab-agent/internal/config"
	"homelab-agent/internal/sysx"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Split-deployment remote gateway access.
//
// When site.json enables splitGateway, the agent runs on an app host (Router 2)
// while the real gateway (Router 1) is monitored read-only over SSH with a
// dedicated key. One compact script per cadence returns every section the
// collectors need; results are cached with per-section TTLs and the last good
// snapshot is kept across failures so the UI degrades to stale-but-honest data.

const (
	remoteFastTTL   = 4 * time.Second
	remoteDockerTTL = 60 * time.Second
	remoteMiscTTL   = 180 * time.Second

	// remoteConntrackMirrorPath is where the gateway conntrack table is mirrored
	// on the app host (tmpfs) so the flow tracker can scan it exactly like a local
	// table.
	remoteConntrackMirrorPath = "/tmp/hl-conntrack-remote"
)

// splitGateway reports whether the gateway is a separate device monitored over SSH.
func splitGateway() bool {
	s := activeSite()
	return s != nil && s.RemoteGatewayEnabled()
}

type remoteStation struct {
	mac          string
	rxB          uint64
	txB          uint64
	signalDbm    int
	connectedSec int64
	linkMbps     float64
}

type remoteStationSample struct {
	rxB, txB uint64
	ts       time.Time
}

// stationPrev keeps per-station byte counters so Wi-Fi client rates can be
// derived from `iw station dump` deltas, the standard OpenWrt replacement for
// vendor traffic daemons.
var stationPrev struct {
	mu sync.Mutex
	m  map[string]remoteStationSample
}

type remoteFastData struct {
	at          time.Time
	osVersion   string
	kernel      string
	uptimeSec   int64
	load1       float64
	loadOK      bool
	memTotalKB  uint64
	memAvailKB  uint64
	memOK       bool
	cpuTotal    []uint64 // index 0 = aggregate "cpu", 1..N = cpu0..cpuN
	cpuIdle     []uint64
	wanIPv4     string
	wanOK       bool
	wanProto    string
	tsJSON      string
	tsOK        bool
	temps       []NamedTemp
	tempC       float64
	tempOK      bool
	ports       []rawPortRead
	portPresent map[string]bool
	ctTotal     int
	ctPerIP     map[string]int
	ctOK        bool
	leases      []byte
	leasesOK    bool
	neigh       []byte
	ubusIfaces  []byte
	radioInfo   map[string]string          // ifname -> iwinfo info output
	stations    map[string][]remoteStation // ifname -> associated stations
	stationsOK  bool
}

type remoteDockerData struct {
	at    time.Time
	ps    []byte
	stats []byte
	ok    bool
}

type remoteSvc struct {
	id      string
	running bool
	enabled bool
}

type remoteMiscData struct {
	at     time.Time
	svc    []remoteSvc
	svcOK  bool
	scan24 []radioScanEntry
	scan5  []radioScanEntry
}

type remoteGateway struct {
	mu         sync.Mutex
	fast       *remoteFastData
	fastBusy   bool
	docker     *remoteDockerData
	dockerBusy bool
	misc       *remoteMiscData
	miscBusy   bool
}

var remoteGW = &remoteGateway{}

// ---------------------------------------------------------------- SSH plumbing

func gatewaySSHArgs(site *config.SiteConfig, timeoutSec int) []string {
	if timeoutSec <= 0 {
		timeoutSec = 3
	}
	return []string{
		"-i", site.GatewaySSHKey(),
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "ConnectTimeout=" + strconv.Itoa(timeoutSec),
		fmt.Sprintf("%s@%s", site.GatewaySSHUser(), strings.TrimSpace(site.GatewayNode.SSHHost)),
	}
}

func runGatewayScript(ctx context.Context, site *config.SiteConfig, script string, timeout time.Duration) ([]byte, error) {
	sec := int(timeout.Seconds())
	if sec < 1 {
		sec = 1
	}
	args := append(gatewaySSHArgs(site, sec), "sh", "-s")
	cmd := sysx.Command(ctx, "/usr/bin/ssh", args...)
	cmd.Stdin = strings.NewReader(script)
	return cmd.Output()
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// runGatewayTool executes one whitelisted probe command (uci/ip/ubus/...) on the
// gateway. Used by the device inventory so it reads the gateway's config, not
// the app host's.
func runGatewayTool(ctx context.Context, name string, args []string, timeout time.Duration) ([]byte, error) {
	site := activeSite()
	if site == nil || !site.RemoteGatewayEnabled() {
		return nil, fmt.Errorf("remote gateway not configured")
	}
	parts := append([]string{name}, args...)
	quoted := make([]string, len(parts))
	for i, p := range parts {
		quoted[i] = shellQuote(p)
	}
	cctx, cancel := context.WithTimeout(ctx, timeout+2*time.Second)
	defer cancel()
	return runGatewayScript(cctx, site, strings.Join(quoted, " ")+"\n", timeout)
}

// runGatewayDockerOut runs `docker <args>` on the gateway and returns combined
// output; non-zero exit is an error.
func runGatewayDockerOut(ctx context.Context, args ...string) (string, error) {
	site := activeSite()
	if site == nil || !site.RemoteGatewayEnabled() {
		return "", fmt.Errorf("remote gateway not configured")
	}
	parts := append([]string{"docker"}, args...)
	quoted := make([]string, len(parts))
	for i, p := range parts {
		quoted[i] = shellQuote(p)
	}
	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	out, err := runGatewayScript(cctx, site, strings.Join(quoted, " ")+"\n", 25*time.Second)
	return string(out), err
}

// ---------------------------------------------------------------- scripts

func nodeRadioIfnames(node config.APNode) []string {
	out := make([]string, 0, len(node.Radios))
	for _, r := range node.Radios {
		if n := strings.TrimSpace(r.Ifname); n != "" {
			out = append(out, n)
		}
	}
	return out
}

func isLocalAPNode(node config.APNode) bool {
	h := strings.TrimSpace(node.SSHHost)
	return h == "" || h == "127.0.0.1" || h == "localhost"
}

func isRemoteAPNode(node config.APNode) bool { return !isLocalAPNode(node) }

// nodeIsGatewayNode reports whether an AP node is the split-deployment gateway.
func nodeIsGatewayNode(node config.APNode, site *config.SiteConfig) bool {
	if site == nil || !site.RemoteGatewayEnabled() {
		return false
	}
	h := strings.TrimSpace(node.SSHHost)
	if h == "" {
		h = strings.TrimSpace(node.IP)
	}
	return h != "" && h == strings.TrimSpace(site.GatewayNode.SSHHost)
}

func remoteAPRadioIfnames(site *config.SiteConfig) []string {
	var out []string
	for _, node := range site.APNodes {
		if !isRemoteAPNode(node) {
			continue
		}
		out = append(out, nodeRadioIfnames(node)...)
	}
	return out
}

// ---------------------------------------------------------------- parsing

func parseRemoteFast(raw string, site *config.SiteConfig) *remoteFastData {
	d := &remoteFastData{
		ctPerIP:     map[string]int{},
		portPresent: map[string]bool{},
		radioInfo:   map[string]string{},
		stations:    map[string][]remoteStation{},
	}
	wanName := site.WANInterfaceName()
	section := ""
	var sysLines, tempLines, wanipLines, portLines, leaseLines, neighLines, ctLines, ubusLines, tsLines []string
	curInfoIf, curStaIf := "", ""
	infoBody := map[string]*strings.Builder{}
	staBody := map[string]*strings.Builder{}
	for _, line := range strings.Split(raw, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "===") && strings.HasSuffix(trim, "===") && len(trim) > 5 {
			key := strings.TrimSuffix(strings.TrimPrefix(trim, "==="), "===")
			curInfoIf, curStaIf = "", ""
			switch {
			case strings.HasPrefix(key, "IF:"):
				curInfoIf = strings.TrimPrefix(key, "IF:")
				if _, ok := infoBody[curInfoIf]; !ok {
					infoBody[curInfoIf] = &strings.Builder{}
				}
			case strings.HasPrefix(key, "STA:"):
				curStaIf = strings.TrimPrefix(key, "STA:")
				if _, ok := staBody[curStaIf]; !ok {
					staBody[curStaIf] = &strings.Builder{}
				}
			default:
				section = key
			}
			continue
		}
		switch {
		case curInfoIf != "":
			infoBody[curInfoIf].WriteString(line)
			infoBody[curInfoIf].WriteByte('\n')
			continue
		case curStaIf != "":
			staBody[curStaIf].WriteString(line)
			staBody[curStaIf].WriteByte('\n')
			continue
		}
		switch section {
		case "SYS":
			sysLines = append(sysLines, line)
		case "TEMP":
			tempLines = append(tempLines, line)
		case "WANIP":
			wanipLines = append(wanipLines, line)
		case "PORTS":
			portLines = append(portLines, line)
		case "LEASES":
			leaseLines = append(leaseLines, line)
		case "NEIGH":
			neighLines = append(neighLines, line)
		case "CT":
			ctLines = append(ctLines, line)
		case "UBUS":
			ubusLines = append(ubusLines, line)
		case "TS":
			tsLines = append(tsLines, line)
		}
	}
	for ifn, sb := range infoBody {
		d.radioInfo[ifn] = sb.String()
	}
	for ifn, sb := range staBody {
		if sts := parseStationDumpBlocks(sb.String()); len(sts) > 0 {
			d.stations[ifn] = sts
			d.stationsOK = true
		} else if _, ok := staBody[ifn]; ok {
			d.stations[ifn] = nil
			d.stationsOK = true
		}
	}

	parseRemoteFastSys(d, sysLines, tempLines)
	parseRemoteFastPorts(d, wanipLines, portLines, wanName)
	// LEASES / NEIGH / UBUS — the section ran, so its content (possibly empty)
	// is authoritative for this snapshot.
	d.leases = []byte(strings.Join(leaseLines, "\n"))
	d.leasesOK = true
	d.neigh = []byte(strings.Join(neighLines, "\n"))
	d.ubusIfaces = []byte(strings.Join(ubusLines, "\n"))
	parseRemoteFastCT(d, ctLines)
	if len(tsLines) > 0 {
		d.tsJSON = strings.TrimSpace(strings.Join(tsLines, ""))
		d.tsOK = strings.HasPrefix(d.tsJSON, "{")
	}
	return d
}

// parseRemoteFastSys fills OS, kernel, uptime, load, memory, per-CPU counters
// and temperature from the SYS and TEMP sections.
func parseRemoteFastSys(d *remoteFastData, sysLines, tempLines []string) {
	// SYS
	for _, line := range sysLines {
		trim := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trim, "OS|"):
			d.osVersion = strings.TrimSpace(strings.TrimPrefix(trim, "OS|"))
		case strings.HasPrefix(trim, "KERNEL|"):
			d.kernel = strings.TrimSpace(strings.TrimPrefix(trim, "KERNEL|"))
		case strings.HasPrefix(trim, "UPTIME|"):
			if f, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimPrefix(trim, "UPTIME|")), 64); err == nil && f > 0 {
				d.uptimeSec = int64(f)
			}
		case strings.HasPrefix(trim, "LOAD|"):
			if f := strings.Fields(strings.TrimPrefix(trim, "LOAD|")); len(f) > 0 {
				if v, err := strconv.ParseFloat(f[0], 64); err == nil {
					d.load1, d.loadOK = v, true
				}
			}
		case strings.HasPrefix(trim, "MemTotal:"):
			if f := strings.Fields(trim); len(f) >= 2 {
				if v, err := strconv.ParseUint(f[1], 10, 64); err == nil {
					d.memTotalKB, d.memOK = v, true
				}
			}
		case strings.HasPrefix(trim, "MemAvailable:"):
			if f := strings.Fields(trim); len(f) >= 2 {
				if v, err := strconv.ParseUint(f[1], 10, 64); err == nil {
					d.memAvailKB = v
				}
			}
		case strings.HasPrefix(trim, "cpu"):
			fields := strings.Fields(trim)
			if len(fields) < 6 {
				continue
			}
			var total, idle uint64
			for i := 1; i < len(fields); i++ {
				v, _ := strconv.ParseUint(fields[i], 10, 64)
				total += v
				if i == 4 || i == 5 {
					idle += v
				}
			}
			d.cpuTotal = append(d.cpuTotal, total)
			d.cpuIdle = append(d.cpuIdle, idle)
		}
	}
	d.temps, d.tempC, d.tempOK = parseRemoteTempSection(tempLines)
}

// parseRemoteFastPorts fills the WAN address and per-port sysfs readings.
func parseRemoteFastPorts(d *remoteFastData, wanipLines, portLines []string, wanName string) {
	// WANIP
	for _, line := range wanipLines {
		if trim := strings.TrimSpace(line); strings.HasPrefix(trim, "PROTO|") {
			if p := strings.TrimSpace(strings.TrimPrefix(trim, "PROTO|")); p != "" {
				d.wanProto = p
			}
		}
	}
	for _, line := range wanipLines {
		fields := strings.Fields(line)
		for i, f := range fields {
			if f == "inet" && i+1 < len(fields) {
				if ip, _, found := strings.Cut(fields[i+1], "/"); found && ip != "" {
					d.wanIPv4, d.wanOK = ip, true
				}
				break
			}
		}
		if d.wanOK {
			break
		}
	}
	// PORTS
	for _, line := range portLines {
		f := strings.Split(strings.TrimSpace(line), "|")
		if len(f) < 6 || f[0] == "" {
			continue
		}
		rd := rawPortRead{name: f[0], state: f[1], sampleAt: time.Now()}
		if sp, err := strconv.Atoi(f[2]); err == nil && sp > 0 {
			rd.speed, rd.speedOK = sp, true
		}
		if v, err := strconv.ParseUint(f[3], 10, 64); err == nil {
			rd.rxB, rd.rxOK = v, true
		}
		if v, err := strconv.ParseUint(f[4], 10, 64); err == nil {
			rd.txB, rd.txOK = v, true
		}
		if v, err := strconv.ParseUint(f[5], 10, 64); err == nil {
			rd.crc, rd.crcOK = v, true
		}
		rd.role = "lan"
		if rd.name == wanName {
			rd.role = "wan"
		}
		d.ports = append(d.ports, rd)
		d.portPresent[rd.name] = true
	}
}

// parseRemoteFastCT fills the conntrack total and per-source-IP counts.
func parseRemoteFastCT(d *remoteFastData, ctLines []string) {
	// CT
	ctSeen := 0
	for _, line := range ctLines {
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		if ctSeen == 0 {
			if n, err := strconv.Atoi(trim); err == nil && n >= 0 {
				d.ctTotal = n
				d.ctOK = true
			}
			ctSeen++
			continue
		}
		f := strings.Fields(trim)
		if len(f) == 2 && strings.HasPrefix(f[1], "src=") {
			if n, err := strconv.Atoi(f[0]); err == nil {
				d.ctPerIP[strings.TrimPrefix(f[1], "src=")] = n
			}
		}
	}
}

func parseRemoteDocker(raw string) *remoteDockerData {
	d := &remoteDockerData{}
	psPart, statPart := raw, ""
	if idx := strings.Index(raw, "===DSTAT==="); idx != -1 {
		psPart = raw[:idx]
		statPart = raw[idx+len("===DSTAT==="):]
	}
	psPart = strings.TrimPrefix(psPart, "===DOCKER===")
	d.ps = []byte(strings.TrimRight(psPart, "\n"))
	d.stats = []byte(strings.TrimRight(statPart, "\n"))
	d.ok = len(strings.TrimSpace(string(d.ps))) > 0
	return d
}

func parseRemoteMisc(raw string) *remoteMiscData {
	d := &remoteMiscData{}
	section := ""
	var scan24, scan5 []radioScanEntry
	for _, line := range strings.Split(raw, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "===SVC===" {
			section = "SVC"
			continue
		}
		if trim == "===SCAN:24===" {
			section = "SCAN24"
			continue
		}
		if trim == "===SCAN:5===" {
			section = "SCAN5"
			continue
		}
		switch section {
		case "SVC":
			parts := strings.Split(trim, "|")
			if len(parts) != 3 {
				continue
			}
			svc := remoteSvc{id: parts[0]}
			svc.running = parts[1] == "1"
			svc.enabled = parts[2] == "1"
			d.svc = append(d.svc, svc)
			d.svcOK = true
		case "SCAN24":
			if e, ok := parseScanLine(trim); ok {
				scan24 = append(scan24, e)
			}
		case "SCAN5":
			if e, ok := parseScanLine(trim); ok {
				scan5 = append(scan5, e)
			}
		}
	}
	d.scan24, d.scan5 = scan24, scan5
	return d
}

// ---------------------------------------------------------------- fetchers

func (rg *remoteGateway) getFast(ctx context.Context) *remoteFastData {
	rg.mu.Lock()
	if rg.fast != nil && time.Since(rg.fast.at) < remoteFastTTL {
		d := rg.fast
		rg.mu.Unlock()
		return d
	}
	if rg.fastBusy {
		d := rg.fast
		rg.mu.Unlock()
		return d
	}
	rg.fastBusy = true
	rg.mu.Unlock()
	defer func() {
		rg.mu.Lock()
		rg.fastBusy = false
		rg.mu.Unlock()
	}()
	site := activeSite()
	if site == nil || !site.RemoteGatewayEnabled() {
		return nil
	}
	fctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	out, err := runGatewayScript(fctx, site, gatewayFastScript(site), 8*time.Second)
	if err != nil || len(out) == 0 {
		rg.mu.Lock()
		d := rg.fast
		rg.mu.Unlock()
		return d
	}
	d := parseRemoteFast(string(out), site)
	d.at = time.Now()
	rg.mu.Lock()
	rg.fast = d
	rg.mu.Unlock()
	return d
}

func (rg *remoteGateway) getDocker(ctx context.Context) *remoteDockerData {
	rg.mu.Lock()
	if rg.docker != nil && time.Since(rg.docker.at) < remoteDockerTTL {
		d := rg.docker
		rg.mu.Unlock()
		return d
	}
	if rg.dockerBusy {
		d := rg.docker
		rg.mu.Unlock()
		return d
	}
	rg.dockerBusy = true
	rg.mu.Unlock()
	defer func() {
		rg.mu.Lock()
		rg.dockerBusy = false
		rg.mu.Unlock()
	}()
	site := activeSite()
	if site == nil || !site.RemoteGatewayEnabled() {
		return nil
	}
	fctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	out, err := runGatewayScript(fctx, site, gatewayDockerScript(), 25*time.Second)
	if err != nil || len(out) == 0 {
		rg.mu.Lock()
		d := rg.docker
		rg.mu.Unlock()
		return d
	}
	d := parseRemoteDocker(string(out))
	d.at = time.Now()
	rg.mu.Lock()
	rg.docker = d
	rg.mu.Unlock()
	return d
}

func (rg *remoteGateway) getMisc(ctx context.Context) *remoteMiscData {
	rg.mu.Lock()
	if rg.misc != nil && time.Since(rg.misc.at) < remoteMiscTTL {
		d := rg.misc
		rg.mu.Unlock()
		return d
	}
	if rg.miscBusy {
		d := rg.misc
		rg.mu.Unlock()
		return d
	}
	rg.miscBusy = true
	rg.mu.Unlock()
	defer func() {
		rg.mu.Lock()
		rg.miscBusy = false
		rg.mu.Unlock()
	}()
	site := activeSite()
	if site == nil || !site.RemoteGatewayEnabled() {
		return nil
	}
	fctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := runGatewayScript(fctx, site, gatewayMiscScript(site), 20*time.Second)
	if err != nil || len(out) == 0 {
		rg.mu.Lock()
		d := rg.misc
		rg.mu.Unlock()
		return d
	}
	d := parseRemoteMisc(string(out))
	d.at = time.Now()
	rg.mu.Lock()
	rg.misc = d
	rg.mu.Unlock()
	return d
}

// remoteFreshFast returns the last gateway snapshot only when it is fresh
// enough for the caller; nil when unavailable or stale beyond maxAge.
func remoteFreshFast(maxAge time.Duration) *remoteFastData {
	d := remoteGW.getFast(context.Background())
	if d == nil || time.Since(d.at) > maxAge {
		return nil
	}
	return d
}

func remoteDockerCached() *remoteDockerData { return remoteGW.getDocker(context.Background()) }
func remoteMiscCached() *remoteMiscData     { return remoteGW.getMisc(context.Background()) }

// remotePortReads feeds the port collector from the gateway snapshot.
func remotePortReads(site *config.SiteConfig) ([]rawPortRead, map[string]bool) {
	d := remoteFreshFast(10 * time.Second)
	if d == nil {
		return nil, map[string]bool{}
	}
	return d.ports, d.portPresent
}

// readGatewayLeaseBytes returns DHCP lease bytes from the gateway: the local
// file when the agent runs on the gateway, the remote snapshot in split mode.
func readGatewayLeaseBytes() ([]byte, error) {
	if splitGateway() {
		if d := remoteFreshFast(30 * time.Second); d != nil && d.leasesOK {
			return d.leases, nil
		}
		return nil, fmt.Errorf("remote DHCP leases unavailable")
	}
	return os.ReadFile("/tmp/dhcp.leases")
}

// gatewayAwareReadLeases serves the device ledger from gateway leases in split
// mode and from the local fallback otherwise.
func gatewayAwareReadLeases(path string, local func(string) ([]byte, error)) ([]byte, error) {
	if splitGateway() && path == "/tmp/dhcp.leases" {
		if d := remoteFreshFast(30 * time.Second); d != nil && d.leasesOK {
			return d.leases, nil
		}
	}
	return local(path)
}

// applyRemoteSystem fills system telemetry from the gateway snapshot, mirroring
// the local collector's CPU delta logic exactly.
func applyRemoteSystem(a *Agent, out *SystemTelemetry, d *remoteFastData) {
	if d.osVersion != "" {
		out.OSVersion = d.osVersion
	}
	if d.kernel != "" {
		out.KernelVersion = d.kernel
	}
	if d.uptimeSec > 0 {
		out.UptimeSec = d.uptimeSec
	}
	if d.loadOK {
		v := round1(d.load1)
		out.Load1 = &v
	}
	if d.memOK && d.memTotalKB > 0 && d.memTotalKB >= d.memAvailKB {
		totalGB := round1(float64(d.memTotalKB) / (1024 * 1024))
		usedGB := round1(float64(d.memTotalKB-d.memAvailKB) / (1024 * 1024))
		out.MemTotalGB = &totalGB
		out.MemUsedGB = &usedGB
	}
	if len(d.cpuTotal) > 0 {
		a.rates.mu.Lock()
		// A baseline taken from the other host would produce a nonsense delta.
		hostSwitch := a.rates.prevCPUHost != "" && a.rates.prevCPUHost != "gateway"
		if d.cpuTotal[0] > 0 && a.rates.prevCPUTotal > 0 && d.cpuTotal[0] > a.rates.prevCPUTotal && !hostSwitch {
			dt := float64(d.cpuTotal[0] - a.rates.prevCPUTotal)
			di := float64(d.cpuIdle[0] - a.rates.prevCPUIdle)
			if dt > 0 {
				v := round1(maxFloat(0, (1.0-di/dt)*100.0))
				out.CPUPct = &v
				a.rates.lastGatewayCPUPct = &v
			}
		} else if a.rates.lastGatewayCPUPct != nil {
			if d.cpuTotal[0] > 0 && d.cpuTotal[0] < a.rates.prevCPUTotal {
				// Gateway counters reset (reboot): drop the stale measurement
				// rather than repeat it.
				a.rates.lastGatewayCPUPct = nil
			} else {
				// Same cached snapshot seen again: repeat the last valid
				// measurement instead of reporting absence.
				last := *a.rates.lastGatewayCPUPct
				out.CPUPct = &last
			}
		}
		a.rates.prevCPUTotal = d.cpuTotal[0]
		a.rates.prevCPUIdle = d.cpuIdle[0]
		a.rates.prevCPUHost = "gateway"
		for idx := 1; idx < len(d.cpuTotal) && idx <= 4; idx++ {
			ci := idx - 1
			if d.cpuTotal[idx] > 0 && a.rates.prevCoreTotal[ci] > 0 && d.cpuTotal[idx] > a.rates.prevCoreTotal[ci] && !hostSwitch {
				dt := float64(d.cpuTotal[idx] - a.rates.prevCoreTotal[ci])
				di := float64(d.cpuIdle[idx] - a.rates.prevCoreIdle[ci])
				if dt > 0 {
					v := round1(maxFloat(0, (1.0-di/dt)*100.0))
					out.CPUCores[ci] = &v
					a.rates.lastGatewayCores[ci] = &v
				}
			} else if a.rates.lastGatewayCores[ci] != nil {
				if d.cpuTotal[idx] > 0 && d.cpuTotal[idx] < a.rates.prevCoreTotal[ci] {
					a.rates.lastGatewayCores[ci] = nil
				} else {
					last := *a.rates.lastGatewayCores[ci]
					out.CPUCores[ci] = &last
				}
			}
			a.rates.prevCoreTotal[ci] = d.cpuTotal[idx]
			a.rates.prevCoreIdle[ci] = d.cpuIdle[idx]
		}
		a.rates.mu.Unlock()
	}
	if d.wanProto != "" {
		out.WanProto = d.wanProto
	}
	if len(d.temps) > 0 {
		out.Temps = d.temps
	}
	if d.tempOK {
		t := d.tempC
		out.TempC = &t
	}
}

// remoteConntrackMirror keeps a tmpfs copy of the gateway conntrack table so the
// direct-flow tracker scans real gateway flows instead of the app host's local
// (unrouted) table.
func (a *Agent) remoteConntrackMirror() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	site := activeSite()
	if site == nil || !site.RemoteGatewayEnabled() {
		return
	}
	for {
		ctx, cancel := context.WithTimeout(a.life.ctx, 8*time.Second)
		out, err := runGatewayScript(ctx, site, "cat /proc/net/nf_conntrack\n", 8*time.Second)
		cancel()
		if err == nil && len(out) > 0 {
			tmp := remoteConntrackMirrorPath + ".tmp"
			if os.WriteFile(tmp, out, 0o600) == nil {
				_ = os.Rename(tmp, remoteConntrackMirrorPath)
			}
		}
		select {
		case <-a.life.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
