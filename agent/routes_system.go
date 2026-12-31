package main

import (
	"context"
	"fmt"
	"homelab-agent/internal/httpx"
	"homelab-agent/internal/sysx"
	"io"
	"log"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var (
	systemExecCombined = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return sysx.Command(ctx, name, args...).CombinedOutput()
	}
	systemRebootDelay = 2 * time.Second
	systemRebootExec  = func(ctx context.Context) error {
		return sysx.Command(ctx, "reboot").Run()
	}
)

type systemRoutes struct{ a *Agent }

func (h systemRoutes) register(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/service", h.handleServiceControl)
	mux.HandleFunc("/api/v1/system/sqm", h.handleSystemSQM)
	mux.HandleFunc("/api/v1/system/fan", h.handleSystemFan)
	mux.HandleFunc("/api/v1/system/wan-reconnect", h.handleWANReconnect)
	mux.HandleFunc("/api/v1/system/backup", h.handleSystemBackup)
	mux.HandleFunc("/api/v1/system/reboot", h.handleSystemReboot)
}

func (h systemRoutes) handleServiceControl(w http.ResponseWriter, r *http.Request) {
	a := h.a
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed, "method not allowed")
		return
	}
	if s := activeSite(); s != nil && s.ControlsDisabled() {
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeUnavailable, "Split gateway mode: service control is managed on the gateway and disabled on the app host")
		return
	}
	var body struct {
		Name   string `json:"name"`
		Action string `json:"action"`
	}
	if err := decodeJSONBody(w, r, &body, 4096); err != nil {
		writeDecodeJSONError(w, err, "bad json")
		return
	}
	allowed := map[string]bool{
		"nikki": true, "tailscale": true, "sqm": true,
		"dnsmasq": true, "dockerd": true, "uhttpd": true,
	}
	if !allowed[body.Name] {
		writeAPIError(w, http.StatusForbidden, httpx.CodeForbidden, "service not allowed")
		return
	}
	if body.Action != "start" && body.Action != "stop" && body.Action != "restart" {
		writeAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, "invalid action")
		return
	}
	if body.Name == "dnsmasq" && body.Action == "stop" {
		writeAPIError(w, http.StatusForbidden, httpx.CodeForbidden, "the core DHCP/DNS service dnsmasq cannot be stopped, only restarted")
		return
	}
	if (body.Name == "uhttpd" || body.Name == "dockerd") && body.Action != "start" {
		writeAPIError(w, http.StatusForbidden, httpx.CodeForbidden, "the management entrance is protected")
		return
	}
	if body.Action == "stop" || body.Action == "restart" {
		if !a.confirmed(r, "service-stop", body.Name+":"+body.Action) {
			writeAPIError(w, http.StatusPreconditionRequired, httpx.CodeConfirmRequired, "re-confirmation required")
			return
		}
	}
	if body.Name == "nikki" {
		a.ops.nikkiMu.Lock()
		defer a.ops.nikkiMu.Unlock()
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	out, err := systemExecCombined(ctx, "/etc/init.d/"+body.Name, body.Action)
	svcs := readHostServices()
	a.cache.mu.Lock()
	a.cache.hostServices = svcs
	a.cache.mu.Unlock()
	a.publishTelemetryOnce()
	level := "notice"
	if body.Action == "stop" {
		level = "warn"
	}
	a.recordAudit("operation", level, fmt.Sprintf("service control %s %s", body.Name, body.Action), map[string]string{
		"service": body.Name,
		"action":  body.Action,
		"ok":      strconv.FormatBool(err == nil),
		"client":  requestClientIP(r),
	})
	if err != nil {
		log.Printf("system: service %s %s failed: %v (output=%q)", body.Name, body.Action, err, strings.TrimSpace(string(out)))
		writeAPIError(w, http.StatusInternalServerError, httpx.CodeInternalError, "service control execution failed")
		return
	}
	if s := strings.TrimSpace(string(out)); s != "" {
		log.Printf("system: service %s %s output: %q", body.Name, body.Action, s)
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (h systemRoutes) handleSystemSQM(w http.ResponseWriter, r *http.Request) {
	a := h.a
	if r.Method == http.MethodGet {
		writeJSON(w, readSQMConfig())
		return
	}
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed, "method not allowed")
		return
	}
	if s := activeSite(); s != nil && s.ControlsDisabled() {
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeUnavailable, "Split gateway mode: SQM is managed by the gateway and disabled on the app host")
		return
	}
	var body struct {
		Enabled  bool `json:"enabled"`
		DownKbps int  `json:"downKbps"`
		UpKbps   int  `json:"upKbps"`
	}
	if err := decodeJSONBody(w, r, &body, 4096); err != nil {
		writeDecodeJSONError(w, err, "bad json")
		return
	}
	if body.DownKbps < 1000 || body.DownKbps > 10000000 || body.UpKbps < 1000 || body.UpKbps > 10000000 {
		writeAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, "invalid bandwidth kbps (must be 1000..10000000)")
		return
	}
	mode := sqmOff
	if body.Enabled {
		mode = sqmBoth
	}
	a.recordAudit("operation", "notice", "commit SQM bandwidth queue changes", map[string]string{
		"enabled":  strconv.FormatBool(body.Enabled),
		"downKbps": strconv.Itoa(body.DownKbps),
		"upKbps":   strconv.Itoa(body.UpKbps),
		"client":   requestClientIP(r),
	})
	(opsBridge{a}).applySQM(w, r, mode, body.DownKbps, body.UpKbps)
}

func (h systemRoutes) handleSystemFan(w http.ResponseWriter, r *http.Request) {
	a := h.a
	if a.sub.fan == nil {
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "fan controller unavailable")
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, map[string]any{"ok": true, "fan": a.sub.fan.Read()})
		return
	}
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed, "method not allowed")
		return
	}
	var req FanControlRequest
	if err := decodeJSONBody(w, r, &req, 4096); err != nil {
		writeDecodeJSONError(w, err, "invalid json")
		return
	}
	tel, err := a.sub.fan.Apply(req, true)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, "invalid fan policy parameters")
		return
	}
	a.recordAudit("operation", "info", "adjust the fan control policy", map[string]string{
		"mode":   req.Mode,
		"client": requestClientIP(r),
	})
	a.triggerTelemetryRefresh()
	writeJSON(w, map[string]any{"ok": true, "fan": tel})
}

func (h systemRoutes) handleWANReconnect(w http.ResponseWriter, r *http.Request) {
	a := h.a
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed, "method not allowed")
		return
	}
	if s := activeSite(); s != nil && s.ControlsDisabled() {
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeUnavailable, "Split gateway mode: WAN redial is managed by the gateway and disabled on the app host")
		return
	}
	if !a.confirmed(r, "wan-reconnect", "wan") {
		writeAPIError(w, http.StatusPreconditionRequired, httpx.CodeConfirmRequired, "re-confirmation required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	out, err := systemExecCombined(ctx, "ifup", "wan")
	a.recordAudit("operation", "warn", "perform WAN redial", map[string]string{
		"ok":     strconv.FormatBool(err == nil),
		"client": requestClientIP(r),
	})
	if err != nil {
		log.Printf("system: wan reconnect failed: %v (output=%q)", err, strings.TrimSpace(string(out)))
		writeAPIError(w, http.StatusInternalServerError, httpx.CodeInternalError, "WAN redial failed")
		return
	}
	if s := strings.TrimSpace(string(out)); s != "" {
		log.Printf("system: wan reconnect output: %q", s)
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (h systemRoutes) handleSystemBackup(w http.ResponseWriter, r *http.Request) {
	a := h.a
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed, "method not allowed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd := sysx.Command(ctx, "sysupgrade", "-b", "-")
	release, err := sysx.PrepareJob(cmd, "backup", installedRouter)
	if err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "backup task unavailable")
		return
	}
	defer release()
	file, err := os.CreateTemp(a.life.cfg.DataDir, ".backup-*")
	if err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "cannot stage the backup")
		return
	}
	defer file.Close()
	// Unlink immediately. No archive survives a crash.
	if err = os.Remove(file.Name()); err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "cannot protect the temporary file")
		return
	}
	cmd.Stdout = &boundedOutput{w: file, left: 32 << 20}
	if err = cmd.Run(); err != nil {
		writeAPIError(w, http.StatusInternalServerError, httpx.CodeInternalError, "backup failed or exceeded the size limit")
		return
	}
	size, err := file.Seek(0, io.SeekCurrent)
	if err != nil || size < 1024 {
		writeAPIError(w, http.StatusInternalServerError, httpx.CodeInternalError, "backup unavailable")
		return
	}
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		writeAPIError(w, http.StatusInternalServerError, httpx.CodeInternalError, "backup unreadable")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	filename := fmt.Sprintf("n150-backup-%s.tar.gz", time.Now().In(cstZone).Format("20060102-1504"))
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	_, _ = io.Copy(w, file)
}

func (h systemRoutes) handleSystemReboot(w http.ResponseWriter, r *http.Request) {
	a := h.a
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed, "method not allowed")
		return
	}
	if s := activeSite(); s != nil && s.ControlsDisabled() {
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeUnavailable, "Split gateway mode: gateway reboot is not available from the app host")
		return
	}
	if !a.confirmed(r, "reboot", "router") {
		writeAPIError(w, http.StatusPreconditionRequired, httpx.CodeConfirmRequired, "re-confirmation required")
		return
	}
	a.recordAudit("operation", "warn", "trigger main router reboot", map[string]string{"client": requestClientIP(r)})
	writeJSON(w, map[string]any{"ok": true, "accepted": true, "message": "rebooting in 2s"})
	baseCtx := a.agentBaseContext()
	delay := systemRebootDelay
	execReboot := systemRebootExec
	go func() {
		defer recoverTask("routes_system")
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-baseCtx.Done():
			return
		case <-timer.C:
		}
		ctx, cancel := context.WithTimeout(baseCtx, 8*time.Second)
		defer cancel()
		_ = execReboot(ctx)
	}()
}

type boundedOutput struct {
	w    io.Writer
	left int
}

func (b *boundedOutput) Write(data []byte) (int, error) {
	if len(data) > b.left {
		return 0, io.ErrShortWrite
	}
	n, err := b.w.Write(data)
	b.left -= n
	return n, err
}
