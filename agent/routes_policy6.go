package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"homelab-agent/internal/httpx"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gw "homelab-agent/internal/gateway"
	"homelab-agent/internal/sysx"
)

const (
	policy6MaxDevices = 64
	policy6MaxZones   = 64
	zbfTableName      = "homelab_zbf"
	zbfBridgeTable    = "homelab_zbf_l2"
)

var (
	validZones   = map[string]bool{"internal": true, "iot": true, "vpn": true, "external": true, "gateway": true}
	validZbfActs = map[string]bool{"allow": true, "limit": true, "block": true}
)

type DevicePolicyRecord struct {
	PolicyVersion   int      `json:"policyVersion,omitempty"`
	MAC             string   `json:"mac"`
	Name            string   `json:"name"`
	IP              string   `json:"ip,omitempty"`
	DownMbps        int      `json:"downMbps"`
	UpMbps          int      `json:"upMbps"`
	ScheduleEnabled bool     `json:"scheduleEnabled"`
	WeekdayStart    string   `json:"weekdayStart"`
	WeekdayEnd      string   `json:"weekdayEnd"`
	WeekendStart    string   `json:"weekendStart"`
	WeekendEnd      string   `json:"weekendEnd"`
	WeeklyMask      []uint32 `json:"weeklyMask,omitempty"`
	DailyQuotaGB    float64  `json:"dailyQuotaGb"`
	QuotaAction     string   `json:"quotaAction"` // "throttle_1m" | "block"
	OverrideUntil   int64    `json:"overrideUntil,omitempty"`
	AppBlocks       []string `json:"appBlocks,omitempty"`
	Enabled         bool     `json:"enabled"`
	UpdatedAt       int64    `json:"updatedAt"`
}

type DeviceControlStore struct {
	// Fallback rescue journal on the data disk. Never considered by planDevices.
	ReleaseOwners *map[string]DevicePolicyRecord `json:"releaseOwners,omitempty"`
	AntiRandomMAC bool                           `json:"antiRandomMac"`
	Devices       map[string]DevicePolicyRecord  `json:"devices"`
}

type ZoneFirewallRule struct {
	ID             string `json:"id"`
	SrcZone        string `json:"srcZone"`
	DstZone        string `json:"dstZone"`
	Name           string `json:"name"`
	Action         string `json:"action"` // "allow" | "limit" | "block"
	ProtoPort      string `json:"protoPort"`
	Enabled        bool   `json:"enabled"`
	Builtin        bool   `json:"builtin,omitempty"`
	KernelEnforced bool   `json:"kernelEnforced"`
	Hits           int64  `json:"hits,omitempty"`
}

type ZoneFirewallStore struct {
	Rules []ZoneFirewallRule `json:"rules"`
}

type policy6State struct {
	a                *Agent
	mu               sync.Mutex
	applyMu          sync.Mutex // zone updates only
	devPath          string
	zonePath         string
	devStore         DeviceControlStore
	zoneStore        ZoneFirewallStore
	wolLast          map[string]time.Time
	lastIoTKey       string
	activeCount      atomic.Int32
	kernelUnknown    atomic.Bool
	releasePending   atomic.Bool
	releasePath      string
	releaseOwners    map[string]DevicePolicyRecord // pre-rescue identity, never used for enforcement
	deviceReadFailed bool
	deviceGate       ctlGate
	command          deviceCommand
	applied          devicePlan               // accessed only under deviceGate
	runtime          map[string]deviceRuntime // published under mu
	deviceError      string
	checkedAt        int64
	retryDevice      bool

	sendWOL  func(mac net.HardwareAddr) error
	applyZBF func(ctx context.Context, rules []ZoneFirewallRule, iotMACs []string) (bool, string, map[string]bool)
}

func defaultZoneRules() []ZoneFirewallRule {
	lanTarget := "LAN"
	if subnet := activeSite().LANSubnet; subnet != "" {
		lanTarget = subnet
	}
	return []ZoneFirewallRule{
		{ID: "zbf-iot-int-est", SrcZone: "iot", DstZone: "internal", Name: "Allow established / related return traffic", Action: "allow", ProtoPort: "ALL / CT STATE", Enabled: true, Builtin: true},
		{ID: "zbf-iot-int-ha", SrcZone: "iot", DstZone: "internal", Name: "Allow sensor and doorbell pushes to Home Assistant", Action: "allow", ProtoPort: "TCP 8123 / UDP 5353", Enabled: true, Builtin: true},
		{ID: "zbf-iot-int-drop", SrcZone: "iot", DstZone: "internal", Name: "Block IoT TCP active scans toward the LAN", Action: "block", ProtoPort: "TCP SYN -> " + lanTarget, Enabled: true, Builtin: true},
		{ID: "zbf-iot-vpn-drop", SrcZone: "iot", DstZone: "vpn", Name: "Block IoT devices from the Tailscale VPN subnet", Action: "block", ProtoPort: "ALL -> 100.64.0.0/10", Enabled: true, Builtin: true},
		{ID: "zbf-iot-ext-lim", SrcZone: "iot", DstZone: "external", Name: "Limit direct IoT internet access to ports 443 / 8883 (optional)", Action: "limit", ProtoPort: "TCP 443 / 8883 (non-proxy flows)", Enabled: false, Builtin: true},
		{ID: "zbf-iot-gw-lim", SrcZone: "iot", DstZone: "gateway", Name: "Block IoT access to router admin ports (SSH / Web / API)", Action: "limit", ProtoPort: "TCP 22/80/443/4180/9090", Enabled: true, Builtin: true},
		{ID: "zbf-vpn-int-ok", SrcZone: "vpn", DstZone: "internal", Name: "Allow Tailscale remote access to LAN devices", Action: "allow", ProtoPort: "ALL", Enabled: true, Builtin: true},
		{ID: "zbf-ext-gw-drop", SrcZone: "external", DstZone: "gateway", Name: "Strictly block direct inbound admin access from WAN", Action: "block", ProtoPort: "ALL INBOUND", Enabled: true, Builtin: true},
	}
}

func newPolicy6State(a *Agent) *policy6State {
	dir := ""
	if a != nil {
		dir = a.life.cfg.DataDir
	}
	s := &policy6State{
		a:        a,
		devPath:  dataFile(dir, "device-control.json"),
		zonePath: dataFile(dir, "zone-firewall.json"),
		devStore: DeviceControlStore{
			AntiRandomMAC: false,
			Devices:       map[string]DevicePolicyRecord{},
		},
		zoneStore: ZoneFirewallStore{
			Rules: defaultZoneRules(),
		},
		wolLast:  map[string]time.Time{},
		sendWOL:  sendMagicPacketUDP,
		applyZBF: applyZoneFirewallNFT,
	}
	if installedRouter && dir == routerDataDir {
		s.command = runDeviceCommand
	}
	if s.devPath != "" {
		raw, err := os.ReadFile(s.devPath)
		s.deviceReadFailed = err != nil && !os.IsNotExist(err) || installedRouter && !routerVolumeReady(dir)
		if err == nil {
			s.deviceReadFailed = true
			var loaded DeviceControlStore
			if len(raw) < 1<<20 && json.Unmarshal(raw, &loaded) == nil {
				s.deviceReadFailed = false
				if loaded.Devices == nil {
					loaded.Devices = map[string]DevicePolicyRecord{}
				}
				s.devStore = loaded
			}
		}
	}
	if s.zonePath != "" {
		if raw, err := os.ReadFile(s.zonePath); err == nil && len(raw) < 1<<20 {
			var loaded ZoneFirewallStore
			if json.Unmarshal(raw, &loaded) == nil && len(loaded.Rules) > 0 {
				s.zoneStore = loaded
			}
		}
	}
	s.initRescue()
	return s
}

func (s *policy6State) dataDir() string {
	if s.a != nil {
		return s.a.life.cfg.DataDir
	}
	return ""
}

func (s *policy6State) saveDevicesLocked() error {
	if s.deviceReadFailed || installedRouter && !routerVolumeReady(s.dataDir()) {
		return fmt.Errorf("the device policy store is not ready")
	}
	if s.devPath == "" {
		return nil
	}
	raw, err := json.Marshal(s.devStore)
	if err != nil {
		return err
	}
	if err := sysx.Replace(s.devPath, raw, 0o600, true); err != nil {
		return err
	}
	if s.a != nil {
		(dbBridge{s.a}).syncPolicy6ToDB(s.devStore, s.zoneStore)
	}
	return nil
}

func (s *policy6State) saveZonesLocked() error {
	if s.zonePath == "" {
		return nil
	}
	raw, err := json.Marshal(s.zoneStore)
	if err != nil {
		return err
	}
	if err := atomicWriteFile(s.zonePath, raw, 0o644); err != nil {
		return err
	}
	if s.a != nil {
		(dbBridge{s.a}).syncPolicy6ToDB(s.devStore, s.zoneStore)
	}
	return nil
}

func (s *policy6State) lookupIPv4(mac string) string {
	if s.a == nil {
		return ""
	}
	mac = upperMAC(mac)
	if mac == "" {
		return ""
	}
	s.a.clients.mu.Lock()
	ip := s.a.clients.macToIPv4[mac]
	if ip == "" {
		ip = s.a.clients.macToIPv4[strings.ToLower(mac)]
	}
	s.a.clients.mu.Unlock()
	if parsed := net.ParseIP(strings.TrimSpace(ip)); parsed != nil {
		if v4 := parsed.To4(); v4 != nil {
			return v4.String()
		}
	}
	return ""
}

func randomShortID(prefix string) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return prefix + "-" + hex.EncodeToString(b[:])
}

type policyRoutesDeps interface {
	Policy6() *policy6State
	Control() *controlPlane
	RecordAudit(kind, level, summary string, fields map[string]string)
	HandleSQMMode(w http.ResponseWriter, r *http.Request)
	DiagnoseConnectivity(ctx context.Context, mac, ip, domain string) gw.DiagReport
	UPnPStatus(ctx context.Context) gw.UPnPStatus
}

type agentPolicyDeps struct{ a *Agent }

func (d agentPolicyDeps) Policy6() *policy6State { return d.a.sub.policy6 }

func (d agentPolicyDeps) Control() *controlPlane { return d.a.sub.ctl }

func (d agentPolicyDeps) RecordAudit(kind, level, summary string, fields map[string]string) {
	d.a.recordAudit(kind, level, summary, fields)
}

func (d agentPolicyDeps) HandleSQMMode(w http.ResponseWriter, r *http.Request) {
	if splitGateway() {
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeUnavailable, "Split gateway mode: SQM is managed by the gateway and disabled on the app host")
		return
	}
	opsBridge(d).handleSQMMode(w, r)
}

func (d agentPolicyDeps) DiagnoseConnectivity(ctx context.Context, mac, ip, domain string) gw.DiagReport {
	return gatewayBridge(d).diagnoseConnectivity(ctx, mac, ip, domain)
}

func (d agentPolicyDeps) UPnPStatus(ctx context.Context) gw.UPnPStatus {
	return gatewayBridge(d).upnpStatus(ctx)
}

type policy6Routes struct{ deps policyRoutesDeps }

func (h policy6Routes) register(mux *http.ServeMux) {
	// 1. Real Wake-on-LAN magic packet endpoint (with 1 req/s per-MAC rate limit)
	mux.HandleFunc("/api/v1/clients/wol", h.handleClientsWOL)
	// 2. Per-device QoS, schedule, daily quota & +30m temporary override
	mux.HandleFunc("/api/v1/policy/device-control", h.handleDevicePolicy)
	// 3. L2/L3 Zone-Based Firewall Matrix API
	mux.HandleFunc("/api/v1/policy/zones", h.handlePolicyZones)
}

func (h policy6Routes) handleClientsWOL(w http.ResponseWriter, r *http.Request) {
	p6 := h.deps.Policy6()
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		MAC  string `json:"mac"`
		Name string `json:"name"`
	}
	if err := decodeJSONBody(w, r, &req, 4096); err != nil {
		writeDecodeJSONError(w, err, "invalid request body")
		return
	}
	hw, err := net.ParseMAC(strings.TrimSpace(req.MAC))
	if err != nil || len(hw) != 6 || hw[0]&0x01 != 0 || hw.String() == "00:00:00:00:00:00" {
		writeAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, "invalid unicast MAC address")
		return
	}
	macUpper := strings.ToUpper(hw.String())
	if p6 != nil {
		p6.mu.Lock()
		if last, ok := p6.wolLast[macUpper]; ok && time.Since(last) < time.Second {
			p6.mu.Unlock()
			writeAPIError(w, http.StatusTooManyRequests, httpx.CodeRateLimited, "operations are too frequent, please retry in 1 second")
			return
		}
		p6.wolLast[macUpper] = time.Now()
		p6.mu.Unlock()
	}
	sender := sendMagicPacketUDP
	if p6 != nil && p6.sendWOL != nil {
		sender = p6.sendWOL
	}
	if err := sender(hw); err != nil {
		log.Printf("wol: send magic packet to %s failed: %v", macUpper, err)
		writeAPIError(w, http.StatusInternalServerError, httpx.CodeInternalError, "failed to send the magic packet")
		return
	}
	h.deps.RecordAudit("operation", "notice", "send remote wake magic packet", map[string]string{
		"mac":    macUpper,
		"name":   strings.TrimSpace(req.Name),
		"status": "ok",
	})
	writeJSON(w, map[string]any{
		"ok":      true,
		"mac":     macUpper,
		"message": "to " + macUpper + " send LAN Wake-on-LAN magic packet",
	})
}

type policyZoneMutation struct {
	Action  string           `json:"action"` // "toggle" | "add" | "delete"
	ID      string           `json:"id"`
	Enabled bool             `json:"enabled"`
	Rule    ZoneFirewallRule `json:"rule"`
}

func (s *policy6State) applyZoneMutationLocked(req policyZoneMutation) (int, string) {
	switch req.Action {
	case "toggle":
		for i := range s.zoneStore.Rules {
			if s.zoneStore.Rules[i].ID == req.ID {
				s.zoneStore.Rules[i].Enabled = req.Enabled
				return 0, ""
			}
		}
		return http.StatusNotFound, "rule not found"
	case "add":
		nr := req.Rule
		nr.SrcZone = strings.ToLower(strings.TrimSpace(nr.SrcZone))
		nr.DstZone = strings.ToLower(strings.TrimSpace(nr.DstZone))
		nr.Action = strings.ToLower(strings.TrimSpace(nr.Action))
		nr.Name = strings.TrimSpace(nr.Name)
		nr.ProtoPort = strings.TrimSpace(nr.ProtoPort)
		if !validZones[nr.SrcZone] || !validZones[nr.DstZone] || !validZbfActs[nr.Action] || nr.Name == "" {
			return http.StatusBadRequest, "invalid zone or rule parameters"
		}
		if len(s.zoneStore.Rules) >= policy6MaxZones {
			return http.StatusConflict, "the zone rule count reached the limit (64)"
		}
		if nr.ProtoPort == "" {
			nr.ProtoPort = "ALL"
		}
		nr.ID = randomShortID("zbf")
		nr.Enabled = true
		nr.Builtin = false
		s.zoneStore.Rules = append(s.zoneStore.Rules, nr)
		return 0, ""
	case "delete":
		for i := range s.zoneStore.Rules {
			if s.zoneStore.Rules[i].ID == req.ID {
				if s.zoneStore.Rules[i].Builtin {
					return http.StatusForbidden, "built-in base rules cannot be deleted; toggle the switch to disable"
				}
				s.zoneStore.Rules = append(s.zoneStore.Rules[:i], s.zoneStore.Rules[i+1:]...)
				return 0, ""
			}
		}
		return http.StatusNotFound, "rule not found"
	default:
		return http.StatusBadRequest, "unknown operation"
	}
}

func (h policy6Routes) handlePolicyZones(w http.ResponseWriter, r *http.Request) {
	p6 := h.deps.Policy6()
	if p6 == nil {
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "the policy service is not initialized")
		return
	}
	switch r.Method {
	case http.MethodGet:
		p6.mu.Lock()
		rules := append([]ZoneFirewallRule{}, p6.zoneStore.Rules...)
		p6.mu.Unlock()
		writeJSON(w, map[string]any{
			"rules":    rules,
			"iotCount": len(p6.collectIoTMACs()),
		})
	case http.MethodPost:
		var req policyZoneMutation
		if err := decodeJSONBody(w, r, &req, 8192); err != nil {
			writeDecodeJSONError(w, err, "invalid request body")
			return
		}
		p6.mu.Lock()
		if code, msg := p6.applyZoneMutationLocked(req); code != 0 {
			p6.mu.Unlock()
			writeAPIError(w, code, apiErrorCodeForStatus(code), msg)
			return
		}
		err := p6.saveZonesLocked()
		p6.mu.Unlock()
		if err != nil {
			log.Printf("policy6: save zones failed: %v", err)
			writeAPIError(w, http.StatusInternalServerError, httpx.CodeInternalError, "save failed")
			return
		}
		applied, msg, updatedRules := p6.reconcileZBF(context.WithoutCancel(r.Context()))
		h.deps.RecordAudit("operation", "notice", "change security-zone firewall rules", map[string]string{
			"action":     req.Action,
			"id":         req.ID,
			"nftApplied": fmt.Sprintf("%v", applied),
		})
		writeJSON(w, map[string]any{
			"ok":         true,
			"rules":      updatedRules,
			"nftApplied": applied,
			"nftMessage": msg,
		})
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed, "method not allowed")
	}
}
