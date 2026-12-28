package main

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type rawPortRead struct {
	name string
	// host distinguishes same-named interfaces across a split topology:
	// "" single-host, "gateway" remote chassis, "appHost" local host.
	host     string
	role     string // "wan" for the configured uplink interface, "lan" otherwise
	state    string
	speed    int
	speedOK  bool
	duplex   string
	rxB      uint64
	rxOK     bool
	txB      uint64
	txOK     bool
	crc      uint64
	crcOK    bool
	sampleAt time.Time
}

func readSysfsPorts() ([]rawPortRead, map[string]bool) {
	reads := make([]rawPortRead, 0, 8)
	present := make(map[string]bool, 8)
	wanName := "eth0"
	if s := activeSite(); s != nil {
		wanName = s.WANInterfaceName()
	}
	for _, name := range physicalPortNames() {
		base := filepath.Join("/sys/class/net", name)
		present[name] = true
		state := readTrim(filepath.Join(base, "operstate"))
		speed, speedErr := strconv.Atoi(readTrim(filepath.Join(base, "speed")))
		speedOK := speedErr == nil && speed > 0
		duplex := readTrim(filepath.Join(base, "duplex"))
		if duplex == "" || duplex == "unknown" {
			duplex = "--"
		} else {
			duplex = strings.ToUpper(duplex[:1]) + duplex[1:]
		}
		rxB, rxErr := strconv.ParseUint(readTrim(filepath.Join(base, "statistics/rx_bytes")), 10, 64)
		txB, txErr := strconv.ParseUint(readTrim(filepath.Join(base, "statistics/tx_bytes")), 10, 64)
		crc, crcErr := strconv.ParseUint(readTrim(filepath.Join(base, "statistics/rx_crc_errors")), 10, 64)
		role := "lan"
		if name == wanName {
			role = "wan"
		}
		reads = append(reads, rawPortRead{
			name:     name,
			role:     role,
			state:    state,
			speed:    speed,
			speedOK:  speedOK,
			duplex:   duplex,
			rxB:      rxB,
			rxOK:     rxErr == nil,
			txB:      txB,
			txOK:     txErr == nil,
			crc:      crc,
			crcOK:    crcErr == nil,
			sampleAt: time.Now(),
		})
	}
	return reads, present
}

// physicalPortNames lists candidate physical Ethernet interfaces, skipping
// loopback, bridges, Wi-Fi AP interfaces and tunnel/virtual devices. Reference
// x86 gateways expose eth0..ethN; OpenWrt DSA devices expose wan/lanN names.
func physicalPortNames() []string {
	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return nil
	}
	out := make([]string, 0, 8)
	for _, e := range entries {
		name := e.Name()
		if isVirtualIface(name) || readTrim(filepath.Join("/sys/class/net", name, "type")) != "1" {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// isVirtualIface reports whether an interface name belongs to a virtual or
// wireless device that is not a physical port of this host.
func isVirtualIface(name string) bool {
	for _, p := range []string{
		"lo", "br-", "phy", "wlan", "wl", "sit", "ip6", "ipip", "tun", "tap",
		"veth", "docker", "wg", "gre", "gretap", "ifb", "bond", "team",
		"swconfig", "vbox", "vmnet", "nubene", "vtun", "hsr", "macsec",
		"erspan", "gtp", "gtpu", "barecon",
	} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// portBaselineKey namespaces rate baselines per host so same-named interfaces
// on the gateway and the app host never share a counter baseline.
func portBaselineKey(rd rawPortRead) string {
	if rd.host == "" {
		return rd.name
	}
	return rd.host + "/" + rd.name
}

func (a *Agent) samplePortsNow() {
	// Read all /sys/class/net files completely OUTSIDE domain locks so slow NIC/sysfs calls never block telemetry.
	var reads []rawPortRead
	var present map[string]bool
	if splitGateway() {
		// Split deployment: the chassis belongs to the remote gateway.
		reads, present = remotePortReads(activeSite())
		if reads == nil {
			// Gateway fetch failed: keep the last known port state and baselines.
			return
		}
		for i := range reads {
			reads[i].host = "gateway"
		}
		// Also report the app host's own physical ports so both chassis of the
		// split topology are visible; local IDs are prefixed to stay unique.
		localReads, localPresent := readSysfsPorts()
		for i := range localReads {
			localReads[i].host = "appHost"
		}
		reads = append(reads, localReads...)
		for k, v := range localPresent {
			present[k] = v
		}
		a.rates.mu.Lock()
		stale := len(reads) > 0 && !reads[0].sampleAt.After(a.rates.lastRemoteSample)
		if !stale {
			a.rates.lastRemoteSample = reads[0].sampleAt
		}
		a.rates.mu.Unlock()
		if stale {
			// Every 2s tick re-consumes the same cached gateway batch; applying
			// it twice would compute dt=0 and clear the live rates.
			return
		}
	} else {
		reads, present = readSysfsPorts()
	}
	applyPortReads(a, reads, present, time.Now())
}

func applyPortReads(a *Agent, reads []rawPortRead, present map[string]bool, now time.Time) {
	ports := make([]PortTelemetry, 0, len(reads))
	histSamples := make([]portSampleInput, 0, len(reads))

	a.rates.mu.Lock()
	// Drop stale baselines for interfaces that temporarily vanished so
	// reappearance re-baselines cleanly. Split-mode keys are "host/iface".
	for k := range a.rates.prevPortSamples {
		ifName := k
		if _, name, ok := strings.Cut(k, "/"); ok {
			ifName = name
		}
		if !present[ifName] {
			delete(a.rates.prevPortSamples, k)
		}
	}
	wanName := ""
	if s := activeSite(); s != nil {
		wanName = s.WANInterfaceName()
	}
	if !present[wanName] {
		a.rates.wanRatePending = true
	}
	for _, rd := range reads {
		linkUp := rd.state == "up"
		var rxMbps, txMbps float64
		var rxDelta, txDelta uint64
		var rxDeltaValid, txDeltaValid, ratesValid bool
		bkey := portBaselineKey(rd)
		if linkUp {
			if prev, ok := a.rates.prevPortSamples[bkey]; ok {
				dt := rd.sampleAt.Sub(prev.ts).Seconds()
				if rd.role == "wan" {
					if dt > 0.2 && prev.rxValid && prev.txValid && rd.rxOK && rd.txOK {
						nextRates := appendRate(a.rates.wanRates, rd.sampleAt, dt, rd.txB, rd.rxB, prev.txB, prev.rxB)
						a.rates.wanRates = nextRates
						a.rates.wanRatePending = len(nextRates) == 0
					} else {
						a.rates.wanRatePending = true
					}
				}
				if dt > 0 && prev.rxValid && rd.rxOK && rd.rxB >= prev.rxB {
					rxDelta = rd.rxB - prev.rxB
					rxDeltaValid = true
				}
				if dt > 0 && prev.txValid && rd.txOK && rd.txB >= prev.txB {
					txDelta = rd.txB - prev.txB
					txDeltaValid = true
				}
				// Accumulate gateway WAN bytes per hour for the 24h total. The
				// app host's own interfaces are not the internet uplink in split
				// mode, so they are excluded.
				if rd.role == "wan" && rd.host != "appHost" && rxDeltaValid && txDeltaValid {
					a.rates.wanHourUpAcc += rxDelta
					a.rates.wanHourDownAcc += txDelta
				}
				// Match live_rates.go validity window for instantaneous Mbps.
				if dt > 0.2 && dt <= rateDtCeiling() && rxDeltaValid && txDeltaValid {
					ratesValid = true
					rxMbps = round3(float64(rxDelta) * 8.0 / 1e6 / dt)
					txMbps = round3(float64(txDelta) * 8.0 / 1e6 / dt)
				}
			} else if rd.role == "wan" {
				// First sample after startup, disconnect, or vanish establishes baseline only.
				a.rates.wanRatePending = true
			}
			if rd.rxOK || rd.txOK {
				a.rates.prevPortSamples[bkey] = prevPortState{
					ts:      rd.sampleAt,
					rxB:     rd.rxB,
					txB:     rd.txB,
					rxValid: rd.rxOK,
					txValid: rd.txOK,
				}
			} else {
				delete(a.rates.prevPortSamples, bkey)
			}
		} else {
			// Link down: drop baseline so no rates are reported while down and reconnection re-baselines cleanly
			delete(a.rates.prevPortSamples, bkey)
			if rd.role == "wan" {
				a.rates.wanRatePending = true
			}
		}

		status := "down"
		if linkUp {
			if rd.speed >= 2500 {
				status = "up-2.5g"
			} else {
				status = "up-1g"
			}
		}
		speed := rd.speed
		if !rd.speedOK {
			speed = 0
		}
		var speedPtr *int
		if linkUp && rd.speedOK {
			spd := speed
			speedPtr = &spd
		}
		var rxPtr, txPtr *float64
		if linkUp && ratesValid {
			rx, tx := rxMbps, txMbps
			rxPtr, txPtr = &rx, &tx
		}
		dispID := rd.name
		if rd.host == "appHost" {
			dispID = "app-" + rd.name
		}
		ports = append(ports, PortTelemetry{
			ID:         dispID,
			Host:       rd.host,
			Role:       rd.role,
			Status:     status,
			SpeedMbps:  speedPtr,
			Duplex:     rd.duplex,
			RxMbps:     rxPtr,
			TxMbps:     txPtr,
			CRCErrors:  rd.crc,
			RatesValid: ratesValid,
		})
		histSamples = append(histSamples, portSampleInput{
			ID:         dispID,
			LinkUp:     linkUp,
			SpeedMbps:  speed,
			RxDelta:    rxDelta,
			TxDelta:    txDelta,
			RxValid:    rxDeltaValid,
			TxValid:    txDeltaValid,
			RxMbps:     rxMbps,
			TxMbps:     txMbps,
			RatesValid: ratesValid,
			CRCErrors:  rd.crc,
			CRCValid:   rd.crcOK,
		})
	}
	a.rates.mu.Unlock()

	a.cache.mu.Lock()
	a.cache.cachedPorts = ports
	a.cache.mu.Unlock()

	if a.sub.portHistory != nil {
		a.sub.portHistory.Record(now, histSamples)
	}
}

func (a *Agent) readPorts() []PortTelemetry {
	a.cache.mu.RLock()
	out := append([]PortTelemetry(nil), a.cache.cachedPorts...)
	a.cache.mu.RUnlock()
	if len(out) == 0 {
		a.samplePortsNow()
		a.cache.mu.RLock()
		out = append([]PortTelemetry(nil), a.cache.cachedPorts...)
		a.cache.mu.RUnlock()
	}
	return out
}
