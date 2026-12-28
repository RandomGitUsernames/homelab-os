package ops

import (
	"bytes"
	"encoding/binary"
	"log"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"homelab-agent/internal/httpx"
	"homelab-agent/internal/sysx"
)

const (
	CaptureMaxBytes = 2 << 20
	CaptureTimeout  = 30 * time.Second
	CaptureKeep     = 5 * time.Minute
)

type CaptureTemplate struct {
	ID     string   `json:"id"`
	Label  string   `json:"label"`
	Iface  string   `json:"-"` // empty: the WAN device, looked up when the capture starts
	Filter []string `json:"-"`
	NeedIP bool     `json:"needIp,omitempty"`
}

var CaptureTemplates = []CaptureTemplate{
	{ID: "wan", Label: "WAN egress"},
	{ID: "lan-dns", Label: "LAN DNS queries", Iface: "br-lan", Filter: []string{"port", "53"}},
	{ID: "lan-dhcp", Label: "LAN DHCP and neighbor discovery", Iface: "br-lan", Filter: []string{"port", "67", "or", "port", "68", "or", "arp", "or", "icmp6"}},
	{ID: "device", Label: "specified device", Iface: "br-lan", NeedIP: true},
}

func CaptureArgs(tpl CaptureTemplate, ip netip.Addr) []string {
	args := []string{"-i", tpl.Iface, "-n", "-U", "-c", "5000", "-s", "256", "-Z", "nobody", "-w", "-"}
	if tpl.NeedIP {
		return append(args, "host", ip.String())
	}
	return append(args, tpl.Filter...)
}

type CaptureStore struct {
	mu       sync.Mutex
	id       string
	name     string
	data     []byte
	timer    *time.Timer
	onChange func(id string, data []byte, timer *time.Timer)
}

func (c *CaptureStore) SetOnChange(fn func(id string, data []byte, timer *time.Timer)) {
	c.mu.Lock()
	c.onChange = fn
	c.mu.Unlock()
}

func (c *CaptureStore) Put(name string, data []byte) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.timer != nil {
		c.timer.Stop()
	}
	id := RandomHex(12)
	c.id, c.name, c.data = id, name, data
	c.timer = time.AfterFunc(CaptureKeep, func() {
		defer sysx.RecoverTask("capture_cleanup")
		c.mu.Lock()
		if c.id == id {
			c.id, c.name, c.data = "", "", nil
			if c.onChange != nil {
				c.onChange("", nil, nil)
			}
		}
		c.mu.Unlock()
	})
	if c.onChange != nil {
		c.onChange(c.id, c.data, c.timer)
	}
	return id
}

func (c *CaptureStore) Take(id string) (string, []byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if id == "" || id != c.id {
		return "", nil, false
	}
	name, data := c.name, c.data
	c.id, c.name, c.data = "", "", nil
	if c.timer != nil {
		c.timer.Stop()
	}
	if c.onChange != nil {
		c.onChange("", nil, nil)
	}
	return name, data, true
}

type CaptureDeps struct {
	Store       *CaptureStore
	Slot        chan struct{}
	Run         ToolExecFn
	WanDevice   func() string
	IsKnownIP   func(ip string) bool
	Confirmed   func(r *http.Request, op, target string) bool
	RecordAudit func(category, level, summary string, fields map[string]string)
}

func HandleCapture(w http.ResponseWriter, r *http.Request, d CaptureDeps) {
	if r.Method == http.MethodGet {
		if id := r.URL.Query().Get("id"); id != "" {
			name, data, ok := d.Store.Take(id)
			if !ok {
				httpx.WriteAPIError(w, http.StatusGone, httpx.CodeGone, "the capture was downloaded or has expired")
				return
			}
			w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
			w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(data)
			return
		}
		httpx.WriteJSON(w, map[string]any{"templates": CaptureTemplates, "maxPackets": 5000, "maxSeconds": int(CaptureTimeout / time.Second)})
		return
	}
	if r.Method != http.MethodPost {
		httpx.WriteAPIError(w, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Template string `json:"template"`
		IP       string `json:"ip"`
	}
	if httpx.DecodeJSONBody(w, r, &body, 4096) != nil {
		httpx.WriteAPIError(w, http.StatusBadRequest, httpx.CodeInvalidJSON, "bad json")
		return
	}
	var tpl CaptureTemplate
	for _, c := range CaptureTemplates {
		if c.ID == body.Template {
			tpl = c
		}
	}
	if tpl.ID == "" {
		httpx.WriteAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, "unknown capture template")
		return
	}
	var ip netip.Addr
	target := tpl.ID
	if tpl.NeedIP {
		var err error
		ip, err = netip.ParseAddr(body.IP)
		known := d.IsKnownIP != nil && d.IsKnownIP(ip.String())
		if err != nil || !ip.Is4() || !ip.IsPrivate() || !known {
			httpx.WriteAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, "only currently online LAN devices can be selected")
			return
		}
		target += ":" + ip.String()
	} else if body.IP != "" {
		httpx.WriteAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, "this template does not accept an address")
		return
	}
	if d.Confirmed == nil || !d.Confirmed(r, "capture.start", target) {
		httpx.WriteAPIError(w, http.StatusPreconditionRequired, httpx.CodePreconditionRequired, "the capture requires confirmation")
		return
	}
	if !TrySlot(d.Slot) {
		WriteBusy(w, "a capture is already running")
		return
	}
	defer func() { <-d.Slot }()
	if tpl.Iface == "" {
		if d.WanDevice == nil {
			httpx.WriteAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "cannot determine the WAN interface")
			return
		}
		if tpl.Iface = d.WanDevice(); !RegexpIface(tpl.Iface) {
			httpx.WriteAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "cannot determine the WAN interface")
			return
		}
	}
	if d.RecordAudit != nil {
		d.RecordAudit("operation", "warn", "Gateway capture "+tpl.Label, map[string]string{"template": tpl.ID, "ip": body.IP, "client": httpx.ClientIP(r)})
	}
	out, err := d.Run(r.Context(), ToolCmd{Class: "capture", Name: "tcpdump", Args: CaptureArgs(tpl, ip), Timeout: CaptureTimeout, MaxOut: CaptureMaxBytes})
	if r.Context().Err() != nil {
		return
	}
	if err == ErrToolBusy {
		WriteBusy(w, "a capture is already running")
		return
	}
	if err == ErrToolUnavailable {
		log.Printf("handleCapture tool unavailable: %v", err)
		httpx.WriteAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "the diagnostic task environment is unavailable")
		return
	}
	capped := err == ErrToolOverflow
	if capped {
		out, err = TrimPcap(out), nil
	}
	if err != nil && err != ErrToolTimeout || len(out) < 24 || len(out) > CaptureMaxBytes || !PcapMagic(out) {
		httpx.WriteAPIError(w, http.StatusBadGateway, httpx.CodeBadGateway, "the capture obtained no data")
		return
	}
	name := "homelab-" + tpl.ID + "-" + time.Now().In(cstZone).Format("20060102-150405") + ".pcap"
	httpx.WriteJSON(w, map[string]any{"ok": true, "id": d.Store.Put(name, out), "bytes": len(out), "name": name, "expiresIn": int(CaptureKeep / time.Second), "timedOut": err == ErrToolTimeout, "capped": capped})
}

func TrimPcap(b []byte) []byte {
	if len(b) < 24 || !PcapMagic(b) {
		return b
	}
	var order binary.ByteOrder = binary.LittleEndian
	if b[0] == 0xa1 {
		order = binary.BigEndian
	}
	end := 24
	for len(b)-end >= 16 {
		next := end + 16 + int(order.Uint32(b[end+8:]))
		if next < end || next > len(b) {
			break
		}
		end = next
	}
	return b[:end]
}

func PcapMagic(b []byte) bool {
	return bytes.HasPrefix(b, []byte{0xd4, 0xc3, 0xb2, 0xa1}) || bytes.HasPrefix(b, []byte{0xa1, 0xb2, 0xc3, 0xd4}) ||
		bytes.HasPrefix(b, []byte{0x4d, 0x3c, 0xb2, 0xa1}) || bytes.HasPrefix(b, []byte{0xa1, 0xb2, 0x3c, 0x4d})
}
