package main

import (
	"context"
	"fmt"
	"homelab-agent/internal/config"
	"homelab-agent/internal/sysx"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Wireless collection uses standard OpenWrt tooling only: `iwinfo <if> info`,
// `iw dev <if> station dump` and `iw dev <if> scan dump`. Every AP node runs
// either locally (app-host radios) or over SSH on the node itself; the gateway
// node's radios additionally ride along in the shared fast remote snapshot.

// apSSHKeyPath is empty when site.json names no key for the primary AP.
func apSSHKeyPath() string {
	if ap, ok := activeSite().PrimaryAP(); ok {
		return ap.SSHKeyPath
	}
	return ""
}

func apSSHStateDir() string {
	base := activeDataDir()
	if base == "" {
		base = filepath.Join(os.TempDir(), "homelab-agent")
	}
	dir := filepath.Join(base, "ssh")
	_ = os.MkdirAll(dir, 0o700)
	_ = os.Chmod(dir, 0o700)
	return dir
}

func nodeSSHTarget(node config.APNode) string {
	host := strings.TrimSpace(node.SSHHost)
	if host == "" {
		host = strings.TrimSpace(node.IP)
	}
	user := strings.TrimSpace(node.SSHUser)
	if user == "" {
		user = "root"
	}
	return user + "@" + host
}

func nodeSSHKey(node config.APNode, site *config.SiteConfig) string {
	if k := strings.TrimSpace(node.SSHKeyPath); k != "" {
		return k
	}
	if site != nil && site.RemoteGatewayEnabled() {
		return site.GatewaySSHKey()
	}
	return ""
}

// nodeSSHArgs builds a dropbear-compatible SSH argument list; the script is the
// remote command string. Unknown options are ignored with a warning by dropbear.
func nodeSSHArgs(node config.APNode, site *config.SiteConfig, script string, connectTimeoutSec int) []string {
	if connectTimeoutSec <= 0 {
		connectTimeoutSec = 2
	}
	sshDir := apSSHStateDir()
	knownHosts := filepath.Join(sshDir, "known_hosts")
	return []string{
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + knownHosts,
		"-o", "ConnectTimeout=" + strconv.Itoa(connectTimeoutSec),
		"-i", nodeSSHKey(node, site),
		nodeSSHTarget(node),
		script,
	}
}

func primaryAPArgs(script string) []string {
	site := activeSite()
	ap, _ := site.PrimaryAP()
	return nodeSSHArgs(ap, site, script, 2)
}

// runNodeScript executes a shell script on an AP node: locally for the app host,
// over SSH for remote nodes.
func runNodeScript(parent context.Context, node config.APNode, script string, timeout time.Duration) ([]byte, error) {
	site := activeSite()
	if isLocalAPNode(node) {
		cctx, cancel := context.WithTimeout(parent, timeout)
		defer cancel()
		// The script rides stdin (`sh -s`) so no shell option concatenation appears.
		cmd := sysx.Command(cctx, "/bin/sh", "-s")
		cmd.Stdin = strings.NewReader(script)
		return cmd.Output()
	}
	key := nodeSSHKey(node, site)
	if key == "" {
		return nil, fmt.Errorf("ap node %q has no ssh key configured", node.ID)
	}
	if _, err := os.Stat(key); err != nil {
		return nil, err
	}
	sec := int(timeout.Seconds())
	cctx, cancel := context.WithTimeout(parent, timeout+2*time.Second)
	defer cancel()
	return sysx.Command(cctx, "/usr/bin/ssh", nodeSSHArgs(node, site, script, sec)...).Output()
}

// nodeForIface finds the AP node that owns a radio interface name.
func nodeForIface(site *config.SiteConfig, ifname string) (config.APNode, bool) {
	if site == nil {
		return config.APNode{}, false
	}
	for _, node := range site.APNodes {
		for _, r := range node.Radios {
			if strings.TrimSpace(r.Ifname) == ifname {
				return node, true
			}
			if p := strings.TrimSpace(r.IfnamePrefix); p != "" && strings.HasPrefix(ifname, p) {
				return node, true
			}
		}
	}
	return config.APNode{}, false
}

func classifyAPIfname(site *config.SiteConfig, ifname string) (uplink, band, ssid string) {
	if u, b, s, matched := site.ClassifyRadioIface(ifname); matched {
		return u, b, s
	}
	primaryID := "ap-main"
	if ap, ok := site.PrimaryAP(); ok && ap.ID != "" {
		primaryID = ap.ID
	}
	switch {
	case ifname == "wl0":
		return primaryID, "5g", "WLAN 5G"
	case ifname == "wl1":
		return primaryID, "2.4g", "WLAN 2.4G"
	case ifname == "wl16" || ifname == "wl17" || ifname == "wl13":
		return primaryID, "iot", "IoT WLAN"
	default:
		return primaryID, "wired", "LAN"
	}
}

func isOwnMeshBSSID(mac string) bool {
	return activeSite().IsOwnRadioBSSID(mac)
}

type apStationSample struct {
	RSSIDbm    int
	NoiseDbm   int
	SNRDb      int
	TxPowerDbm int
	SSID       string
}

var (
	reSingleAssoc = regexp.MustCompile(`^([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\s+\S+\s+\S+\s+(-?\d+)\s*dBm\s+(-?\d+)\s*dBm\s+(\d+)\s+(\d+)M`)
	reSingleTxPwr = regexp.MustCompile(`Tx-Power:\s*(-?\d+)\s*dBm`)
	reSingleESSID = regexp.MustCompile(`ESSID:\s*"([^"]*)"`)
)

// fetchXiaomiAPSingleIfaceSample queries ONE radio interface on the node that
// owns it (locally or over SSH) for fast Walk-Test sampling. Kept name for the
// floorplan route wiring.
func fetchXiaomiAPSingleIfaceSample(parent context.Context, ifname, targetMAC string) (apStationSample, bool) {
	targetMAC = strings.ToUpper(strings.TrimSpace(targetMAC))
	site := activeSite()
	if targetMAC == "" || site == nil {
		return apStationSample{}, false
	}
	node, ok := nodeForIface(site, ifname)
	if !ok {
		return apStationSample{}, false
	}
	if !isLocalAPNode(node) {
		key := nodeSSHKey(node, site)
		if key == "" {
			return apStationSample{}, false
		}
		if _, err := os.Stat(key); err != nil {
			return apStationSample{}, false
		}
	}
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	script := "iwinfo " + ifname + " info 2>/dev/null\necho ===ASSOC===\niwinfo " + ifname + " assoclist 2>/dev/null"
	out, err := runNodeScript(ctx, node, script, 8*time.Second)
	if err != nil || len(out) == 0 {
		return apStationSample{}, false
	}
	raw := string(out)
	infoPart, assocPart := raw, ""
	if idx := strings.Index(raw, "===ASSOC==="); idx != -1 {
		infoPart = raw[:idx]
		assocPart = raw[idx+len("===ASSOC==="):]
	}
	var sample apStationSample
	if m := reSingleTxPwr.FindStringSubmatch(infoPart); len(m) >= 2 {
		sample.TxPowerDbm, _ = strconv.Atoi(m[1])
	}
	if m := reSingleESSID.FindStringSubmatch(infoPart); len(m) >= 2 {
		sample.SSID = m[1]
	}
	for _, line := range strings.Split(assocPart, "\n") {
		m := reSingleAssoc.FindStringSubmatch(strings.TrimSpace(line))
		if len(m) < 5 {
			continue
		}
		if strings.ToUpper(m[1]) != targetMAC {
			continue
		}
		rssi, _ := strconv.Atoi(m[2])
		noise, _ := strconv.Atoi(m[3])
		snr, _ := strconv.Atoi(m[4])
		if rssi < -98 || rssi > -15 {
			return apStationSample{}, false
		}
		sample.RSSIDbm = rssi
		sample.NoiseDbm = noise
		sample.SNRDb = snr
		return sample, true
	}
	return apStationSample{}, false
}

type radioScanEntry struct {
	freq int
	sig  int
}

var (
	reRadioESSID = regexp.MustCompile(`ESSID:\s*"([^"]*)"`)
	reRadioChan  = regexp.MustCompile(`Channel:\s*(\d+)\s*\(([^)]+)\)`)
	reRadioTxPwr = regexp.MustCompile(`Tx-Power:\s*(-?\d+)\s*dBm`)
	reRadioNoise = regexp.MustCompile(`Noise:\s*(-?\d+)\s*dBm`)
	reRadioRate  = regexp.MustCompile(`Bit Rate:\s+([0-9.]+)\s*MBit/s`)
	reRadioWidth = regexp.MustCompile(`^width:\s*(\d+)\s*MHz$`)
)

func applyRadioInfoLine(r *RadioTelemetry, trim string) {
	if m := reRadioESSID.FindStringSubmatch(trim); len(m) == 2 {
		r.SSID = m[1]
	}
	if m := reRadioChan.FindStringSubmatch(trim); len(m) == 3 {
		r.Channel, _ = strconv.Atoi(m[1])
		r.FreqGHz = strings.TrimSpace(m[2])
		if f, err := strconv.ParseFloat(strings.TrimSuffix(r.FreqGHz, " GHz"), 64); err == nil && f >= 5.9 {
			r.Band = "6 GHz"
		} else if r.Channel > 14 {
			r.Band = "5 GHz"
		} else if r.Channel > 0 {
			r.Band = "2.4 GHz"
		}
	}
	if m := reRadioTxPwr.FindStringSubmatch(trim); len(m) == 2 {
		r.TxPowerDbm, _ = strconv.Atoi(m[1])
	}
	if m := reRadioNoise.FindStringSubmatch(trim); len(m) == 2 {
		r.NoiseFloorDbm, _ = strconv.Atoi(m[1])
	}
	if m := reRadioRate.FindStringSubmatch(trim); len(m) == 2 {
		r.MaxRateMbps, _ = strconv.ParseFloat(m[1], 64)
	}
	if m := reRadioWidth.FindStringSubmatch(trim); len(m) == 2 {
		r.WidthMHz, _ = strconv.Atoi(m[1])
	}
}

func wifiChannelToFreqMHz(ch int) int {
	if ch == 14 {
		return 2484
	}
	if ch >= 1 && ch <= 13 {
		return 2407 + ch*5
	}
	if ch >= 36 {
		return 5000 + ch*5
	}
	return 0
}

func finalizeRadioTelemetry(order []string, byIf map[string]*RadioTelemetry, scan24, scan5 []radioScanEntry) []RadioTelemetry {
	var result []RadioTelemetry
	for _, ifn := range order {
		r := byIf[ifn]
		if r.Channel == 0 && r.SSID == "" {
			continue
		}
		targetFreq := wifiChannelToFreqMHz(r.Channel)
		if r.Band == "6 GHz" {
			// 6 GHz channel numbers overlap 5 GHz ones; the measured frequency wins.
			if f, err := strconv.ParseFloat(strings.TrimSuffix(r.FreqGHz, " GHz"), 64); err == nil && f > 0 {
				targetFreq = int(f * 1000)
			}
		}
		list := scan24
		if r.Band == "5 GHz" || r.Band == "6 GHz" {
			list = scan5
		}
		totalExt := 0
		strongExt := 0
		strongest := -100
		for _, s := range list {
			if targetFreq == 0 || s.freq == targetFreq {
				totalExt++
				if s.sig >= -75 {
					strongExt++
				}
				if s.sig > strongest {
					strongest = s.sig
				}
			}
		}
		r.CoChannelExternal = totalExt
		r.StrongNeighbors = strongExt
		if totalExt > 0 {
			r.StrongestDbm = strongest
		} else {
			r.StrongestDbm = 0
		}
		result = append(result, *r)
	}
	return result
}

// ---------------------------------------------------------------- station dumps

var (
	reStationHead    = regexp.MustCompile(`^Station\s+([0-9A-Fa-f:]{17})`)
	reStationRxBytes = regexp.MustCompile(`rx bytes:\s+(\d+)`)
	reStationTxBytes = regexp.MustCompile(`tx bytes:\s+(\d+)`)
	reStationConn    = regexp.MustCompile(`connected time:\s+(\d+)`)
	reStationSignal  = regexp.MustCompile(`signal:\s+(-?\d+)`)
	reStationBitrate = regexp.MustCompile(`tx bitrate:\s+([0-9.]+)\s*MBit/s`)
)

func parseStationDumpBlocks(text string) []remoteStation {
	var out []remoteStation
	var cur *remoteStation
	for _, line := range strings.Split(text, "\n") {
		trim := strings.TrimSpace(line)
		if m := reStationHead.FindStringSubmatch(trim); m != nil {
			if cur != nil {
				out = append(out, *cur)
			}
			cur = &remoteStation{mac: strings.ToUpper(m[1])}
			continue
		}
		if cur == nil {
			continue
		}
		if m := reStationRxBytes.FindStringSubmatch(trim); m != nil {
			cur.rxB, _ = strconv.ParseUint(m[1], 10, 64)
		} else if m := reStationTxBytes.FindStringSubmatch(trim); m != nil {
			cur.txB, _ = strconv.ParseUint(m[1], 10, 64)
		} else if m := reStationConn.FindStringSubmatch(trim); m != nil {
			cur.connectedSec, _ = strconv.ParseInt(m[1], 10, 64)
		} else if m := reStationSignal.FindStringSubmatch(trim); m != nil {
			cur.signalDbm, _ = strconv.Atoi(m[1])
		} else if m := reStationBitrate.FindStringSubmatch(trim); m != nil {
			cur.linkMbps, _ = strconv.ParseFloat(m[1], 64)
		}
	}
	if cur != nil {
		out = append(out, *cur)
	}
	return out
}

// parseStationSections splits `===STA:<if>===`-marked station dumps per interface.
func parseStationSections(raw string) map[string][]remoteStation {
	out := map[string][]remoteStation{}
	cur := ""
	var body strings.Builder
	flush := func() {
		if cur != "" {
			if sts := parseStationDumpBlocks(body.String()); sts != nil {
				out[cur] = sts
			}
		}
		body.Reset()
	}
	for _, line := range strings.Split(raw, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "===STA:") && strings.HasSuffix(trim, "===") {
			flush()
			cur = strings.TrimSuffix(strings.TrimPrefix(trim, "===STA:"), "===")
			continue
		}
		if cur != "" {
			body.WriteString(line)
			body.WriteByte('\n')
		}
	}
	flush()
	return out
}

func stationScript(ifaces []string) string {
	var b strings.Builder
	b.WriteString("for i in")
	for _, i := range ifaces {
		b.WriteString(" ")
		b.WriteString(i)
	}
	// busybox ash rejects `for i in a b c do`; the interface list must end
	// with a semicolon (or newline) before `do`.
	b.WriteString("; do\n echo \"===STA:$i===\"\n iw dev $i station dump 2>/dev/null\n done\n")
	return b.String()
}

func radioInfoScript(ifaces []string) string {
	var b strings.Builder
	for _, i := range ifaces {
		b.WriteString("echo \"===IF:" + i + "===\"\n")
		b.WriteString("iwinfo " + i + " info 2>/dev/null\n")
		b.WriteString("echo \"===STAS:" + i + "===\"\n")
		b.WriteString("iwinfo " + i + " assoclist 2>/dev/null | grep -c dBm\n")
	}
	return b.String()
}

// parseRadioInfoSections splits `===IF:<if>===` info and `===STAS:<if>===` counts.
func parseRadioInfoSections(raw string, ifaces []string) (map[string]*RadioTelemetry, map[string]int) {
	byIf := make(map[string]*RadioTelemetry, len(ifaces))
	stas := make(map[string]int)
	cur, mode := "", ""
	for _, line := range strings.Split(raw, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "===IF:") && strings.HasSuffix(trim, "===") {
			cur = strings.TrimSuffix(strings.TrimPrefix(trim, "===IF:"), "===")
			mode = "if"
			if _, ok := byIf[cur]; !ok {
				byIf[cur] = &RadioTelemetry{Iface: cur}
			}
			continue
		}
		if strings.HasPrefix(trim, "===STAS:") && strings.HasSuffix(trim, "===") {
			cur = strings.TrimSuffix(strings.TrimPrefix(trim, "===STAS:"), "===")
			mode = "stas"
			continue
		}
		switch mode {
		case "if":
			if r := byIf[cur]; r != nil {
				applyRadioInfoLine(r, trim)
			}
		case "stas":
			if n, err := strconv.Atoi(trim); err == nil {
				stas[cur] = n
			}
		}
	}
	return byIf, stas
}

// ---------------------------------------------------------------- client fetch

func mergeStationMap(site *config.SiteConfig, res map[string]apClientInfo, stations map[string][]remoteStation, now time.Time) {
	for ifn, list := range stations {
		uplink, band, ssid := classifyAPIfname(site, ifn)
		for _, st := range list {
			key := ifn + "|" + st.mac
			var rxBps, txBps float64
			stationPrev.mu.Lock()
			if stationPrev.m == nil {
				stationPrev.m = make(map[string]remoteStationSample, 64)
			}
			if prev, ok := stationPrev.m[key]; ok {
				dt := now.Sub(prev.ts).Seconds()
				if dt > 0.5 && st.rxB >= prev.rxB && st.txB >= prev.txB {
					rxBps = float64(st.rxB-prev.rxB) * 8 / 1e6 / dt
					txBps = float64(st.txB-prev.txB) * 8 / 1e6 / dt
				}
			}
			stationPrev.m[key] = remoteStationSample{rxB: st.rxB, txB: st.txB, ts: now}
			if len(stationPrev.m) > 1024 {
				for k, v := range stationPrev.m {
					if now.Sub(v.ts) > 10*time.Minute {
						delete(stationPrev.m, k)
					}
				}
			}
			stationPrev.mu.Unlock()
			res[st.mac] = apClientInfo{
				Ifname:        ifn,
				UplinkNode:    uplink,
				Band:          band,
				SSID:          ssid,
				Online:        true,
				UptimeSec:     st.connectedSec,
				SignalDbm:     st.signalDbm,
				LinkSpeedMbps: int(st.linkMbps),
				RxMbps:        round4(rxBps),
				TxMbps:        round4(txBps),
				TotalRxGB:     round2(float64(st.rxB) / (1024 * 1024 * 1024)),
				TotalTxGB:     round2(float64(st.txB) / (1024 * 1024 * 1024)),
			}
		}
	}
}

func enrichStationsFromLeases(res map[string]apClientInfo) {
	var b []byte
	if splitGateway() {
		if d := remoteFreshFast(30 * time.Second); d != nil && d.leasesOK {
			b = d.leases
		}
	} else {
		b, _ = os.ReadFile("/tmp/dhcp.leases")
	}
	if len(b) == 0 {
		return
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		mac := strings.ToUpper(f[1])
		host := strings.TrimSpace(f[3])
		if host == "" || host == "*" {
			continue
		}
		if info, ok := res[mac]; ok {
			info.Hostname = host
			res[mac] = info
		}
	}
}

// fetchAPClients collects associated-station telemetry from every configured AP
// node: the gateway node rides the shared remote snapshot when fresh, other
// remote nodes are queried over SSH, and app-host radios run locally.
func fetchAPClients(parent context.Context) (map[string]apClientInfo, bool) {
	site := activeSite()
	res := make(map[string]apClientInfo)
	anyOK := false
	if site == nil {
		return res, false
	}
	now := time.Now()
	var fast *remoteFastData
	if site.RemoteGatewayEnabled() {
		fast = remoteFreshFast(15 * time.Second)
	}
	for _, node := range site.APNodes {
		if len(node.Radios) == 0 {
			continue
		}
		ifaces := nodeRadioIfnames(node)
		if len(ifaces) == 0 {
			continue
		}
		var stations map[string][]remoteStation
		switch {
		case isLocalAPNode(node):
			out, err := runNodeScript(parent, node, stationScript(ifaces), 6*time.Second)
			if err != nil {
				continue
			}
			stations = parseStationSections(string(out))
		case fast != nil && fast.stationsOK && nodeIsGatewayNode(node, site):
			stations = fast.stations
		default:
			out, err := runNodeScript(parent, node, stationScript(ifaces), 8*time.Second)
			if err != nil {
				continue
			}
			stations = parseStationSections(string(out))
		}
		mergeStationMap(site, res, stations, now)
		anyOK = true
	}
	if anyOK && len(res) > 0 {
		enrichStationsFromLeases(res)
	}
	return res, anyOK
}

// ---------------------------------------------------------------- radio fetch

var localScanCache struct {
	mu  sync.Mutex
	at  time.Time
	s24 []radioScanEntry
	s5  []radioScanEntry
}

// localRadioScans runs best-effort neighbour scans on app-host radios at most
// every 5 minutes so AP operation is barely disturbed.
func localRadioScans(parent context.Context, node config.APNode) ([]radioScanEntry, []radioScanEntry) {
	localScanCache.mu.Lock()
	if !localScanCache.at.IsZero() && time.Since(localScanCache.at) < 5*time.Minute {
		s24, s5 := localScanCache.s24, localScanCache.s5
		localScanCache.mu.Unlock()
		return s24, s5
	}
	localScanCache.mu.Unlock()
	var if24, if5 string
	for _, radio := range node.Radios {
		ifn := strings.TrimSpace(radio.Ifname)
		if ifn == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(radio.Band)) {
		case "2.4g":
			if if24 == "" {
				if24 = ifn
			}
		case "5g", "6g":
			if if5 == "" {
				if5 = ifn
			}
		}
	}
	if if24 == "" && if5 == "" {
		return nil, nil
	}
	scanAWK := "awk '/^BSS / {b=$2; f=0; s=-100} /freq:/ {f=$2} /signal:/ {s=$2; print b, f, s}'"
	var b strings.Builder
	if if24 != "" {
		b.WriteString("echo \"===SCAN:24===\"\niw dev " + if24 + " scan dump 2>/dev/null | " + scanAWK + "\n")
	}
	if if5 != "" {
		b.WriteString("echo \"===SCAN:5===\"\niw dev " + if5 + " scan dump 2>/dev/null | " + scanAWK + "\n")
	}
	out, err := runNodeScript(parent, node, b.String(), 12*time.Second)
	localScanCache.mu.Lock()
	localScanCache.at = time.Now()
	if err != nil {
		localScanCache.mu.Unlock()
		return nil, nil
	}
	var s24, s5 []radioScanEntry
	section := ""
	for _, line := range strings.Split(string(out), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "===SCAN:24===" {
			section = "24"
			continue
		}
		if trim == "===SCAN:5===" {
			section = "5"
			continue
		}
		if e, ok := parseScanLine(trim); ok {
			if section == "24" {
				s24 = append(s24, e)
			} else if section == "5" {
				s5 = append(s5, e)
			}
		}
	}
	localScanCache.s24, localScanCache.s5 = s24, s5
	localScanCache.mu.Unlock()
	return s24, s5
}

// fetchAPRadios collects radio telemetry for every configured AP node.
func fetchAPRadios(parent context.Context) ([]RadioTelemetry, bool) {
	site := activeSite()
	if site == nil {
		return nil, false
	}
	var order []string
	byIf := make(map[string]*RadioTelemetry)
	var scan24, scan5 []radioScanEntry
	anyOK := false
	var fast *remoteFastData
	var misc *remoteMiscData
	if site.RemoteGatewayEnabled() {
		fast = remoteFreshFast(15 * time.Second)
		misc = remoteMiscCached()
	}
	for _, node := range site.APNodes {
		if len(node.Radios) == 0 {
			continue
		}
		ifaces := nodeRadioIfnames(node)
		if len(ifaces) == 0 {
			continue
		}
		if isLocalAPNode(node) {
			out, err := runNodeScript(parent, node, radioInfoScript(ifaces), 6*time.Second)
			if err != nil {
				continue
			}
			byIf2, stas := parseRadioInfoSections(string(out), ifaces)
			for _, ifn := range ifaces {
				r := byIf2[ifn]
				if r == nil {
					continue
				}
				if n, ok := stas[ifn]; ok {
					r.ClientsCount = n
				}
				order = append(order, ifn)
				byIf[ifn] = r
			}
			anyOK = true
			s24, s5 := localRadioScans(parent, node)
			scan24 = append(scan24, s24...)
			scan5 = append(scan5, s5...)
		} else if fast != nil && nodeIsGatewayNode(node, site) && len(fast.radioInfo) > 0 {
			for _, radio := range node.Radios {
				ifn := strings.TrimSpace(radio.Ifname)
				if ifn == "" {
					continue
				}
				info, ok := fast.radioInfo[ifn]
				if !ok || strings.TrimSpace(info) == "" {
					continue
				}
				r := &RadioTelemetry{Iface: ifn}
				for _, line := range strings.Split(info, "\n") {
					applyRadioInfoLine(r, strings.TrimSpace(line))
				}
				if sts, ok := fast.stations[ifn]; ok {
					r.ClientsCount = len(sts)
				}
				order = append(order, ifn)
				byIf[ifn] = r
			}
			anyOK = true
			if misc != nil {
				scan24 = append(scan24, misc.scan24...)
				scan5 = append(scan5, misc.scan5...)
			}
		} else {
			out, err := runNodeScript(parent, node, radioInfoScript(ifaces), 8*time.Second)
			if err != nil {
				continue
			}
			byIf2, stas := parseRadioInfoSections(string(out), ifaces)
			for _, ifn := range ifaces {
				r := byIf2[ifn]
				if r == nil {
					continue
				}
				if n, ok := stas[ifn]; ok {
					r.ClientsCount = n
				}
				order = append(order, ifn)
				byIf[ifn] = r
			}
			anyOK = true
		}
	}
	if len(order) == 0 || !anyOK {
		return nil, false
	}
	result := finalizeRadioTelemetry(order, byIf, scan24, scan5)
	if len(result) == 0 {
		return nil, false
	}
	return result, true
}

func (a *Agent) refreshRadios(force bool) ([]RadioTelemetry, string) {
	a.wireless.radiosMu.Lock()
	defer a.wireless.radiosMu.Unlock()
	a.wireless.mu.Lock()
	if !force && len(a.wireless.cachedRadios) > 0 && time.Since(a.wireless.radiosChecked) < 45*time.Second {
		cp := append([]RadioTelemetry(nil), a.wireless.cachedRadios...)
		ts := a.wireless.radiosUpdatedAt
		a.wireless.mu.Unlock()
		return cp, ts
	}
	a.wireless.mu.Unlock()

	radios, ok := fetchAPRadios(a.life.ctx)
	a.wireless.mu.Lock()
	a.wireless.radiosChecked = time.Now()
	var apSnap map[string]apClientInfo
	if ok {
		a.wireless.cachedRadios = radios
		a.wireless.radiosSampled = a.wireless.radiosChecked
		a.wireless.radiosUpdatedAt = a.wireless.radiosSampled.In(cstZone).Format("15:04:05")
		apSnap = make(map[string]apClientInfo, len(a.wireless.apClients))
		for k, v := range a.wireless.apClients {
			apSnap[k] = v
		}
	}
	res := append([]RadioTelemetry(nil), a.wireless.cachedRadios...)
	updated := a.wireless.radiosUpdatedAt
	a.wireless.mu.Unlock()
	if ok && a.sub.radioHistory != nil {
		a.sub.radioHistory.Record(time.Now(), radios, apSnap)
	}
	return res, updated
}
