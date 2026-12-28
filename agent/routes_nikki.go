package main

import (
	"context"
	"encoding/json"
	"fmt"
	"homelab-agent/internal/httpx"
	"homelab-agent/internal/safeops"
	"homelab-agent/internal/sysx"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

var (
	nikkiExecRun = func(ctx context.Context, name string, args ...string) error {
		return sysx.Command(ctx, name, args...).Run()
	}
	nikkiExecOutput = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return sysx.Command(ctx, name, args...).Output()
	}
	nikkiExecCombined = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return sysx.Command(ctx, name, args...).CombinedOutput()
	}
)

type nikkiRoutes struct{ a *Agent }

func (h nikkiRoutes) register(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/nikki/action", h.handleNikkiAction)
	mux.HandleFunc("/api/v1/nikki/rules", h.handleNikkiRules)
}

func (h nikkiRoutes) handleNikkiAction(w http.ResponseWriter, r *http.Request) {
	a := h.a
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed, "method not allowed")
		return
	}
	if splitGateway() {
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeUnavailable, "Split gateway mode: the proxy core (Nikki/Mihomo) is not deployed on the app host")
		return
	}
	var body struct {
		Action string `json:"action"`
	}
	if err := decodeJSONBody(w, r, &body, 4096); err != nil {
		writeDecodeJSONError(w, err, "bad json")
		return
	}
	switch body.Action {
	case "start", "stop", "restart", "update_subscription":
	default:
		writeAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, "invalid action")
		return
	}
	if !a.confirmed(r, "nikki-op", body.Action) {
		writeAPIError(w, http.StatusPreconditionRequired, httpx.CodeConfirmRequired, "re-confirmation required")
		return
	}
	a.ops.nikkiMu.Lock()
	defer a.ops.nikkiMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	switch body.Action {
	case "start":
		if !h.setNikkiUCIEnabled(ctx, w, "1") {
			return
		}
		h.runNikkiInitAction(ctx, w, r, body.Action, "restart")
	case "stop":
		if !h.setNikkiUCIEnabled(ctx, w, "0") {
			return
		}
		h.runNikkiInitAction(ctx, w, r, body.Action, "stop")
	case "restart":
		h.runNikkiInitAction(ctx, w, r, body.Action, "restart")
	case "update_subscription":
		h.handleNikkiSubscriptionUpdate(ctx, w, r, body.Action)
	}
}

func (h nikkiRoutes) setNikkiUCIEnabled(ctx context.Context, w http.ResponseWriter, val string) bool {
	uCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := nikkiExecRun(uCtx, "uci", "set", "nikki.config.enabled="+val); err != nil {
		writeAPIError(w, http.StatusInternalServerError, httpx.CodeInternalError, "failed to write the Nikki switch configuration")
		return false
	}
	cCtx, cCancel := context.WithTimeout(ctx, 5*time.Second)
	defer cCancel()
	if err := nikkiExecRun(cCtx, "uci", "commit", "nikki"); err != nil {
		writeAPIError(w, http.StatusInternalServerError, httpx.CodeInternalError, "failed to commit the Nikki switch configuration")
		return false
	}
	return true
}

func (h nikkiRoutes) runNikkiInitAction(ctx context.Context, w http.ResponseWriter, r *http.Request, action, initArg string) {
	out, err := nikkiExecCombined(ctx, "/etc/init.d/nikki", initArg)
	level := "notice"
	if action == "stop" {
		level = "warn"
	}
	h.a.recordAudit("operation", level, "Nikki operation: "+action, map[string]string{
		"action": action,
		"ok":     fmt.Sprintf("%t", err == nil),
		"client": requestClientIP(r),
	})
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "Nikki operation failed", "output": string(out)})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "output": string(out)})
}

func (h nikkiRoutes) handleNikkiSubscriptionUpdate(ctx context.Context, w http.ResponseWriter, r *http.Request, action string) {
	a := h.a
	profOut, _ := nikkiExecOutput(ctx, "uci", "-q", "get", "nikki.config.profile")
	prof := strings.TrimSpace(string(profOut))
	if strings.HasPrefix(prof, "file:") {
		// Router-native profile with live proxy-providers: hot-refresh proxy providers via Mihomo API (zero disconnect).
		updated, failed := h.refreshMihomoProxyProviders(ctx)
		(opsBridge{a}).refreshMihomoMeta(true)
		a.publishTelemetryOnce()
		if updated == 0 && failed > 0 {
			a.recordAudit("operation", "warn", "Nikki remote node pool update failed", map[string]string{"action": action, "client": requestClientIP(r)})
			writeJSONStatus(w, http.StatusBadGateway, map[string]any{"ok": false, "error": "remote node pool update failed"})
			return
		}
		a.recordAudit("operation", "notice", fmt.Sprintf("Nikki hot-updated %d remote node pool(s)", updated), map[string]string{"action": action, "client": requestClientIP(r)})
		writeJSON(w, map[string]any{"ok": true, "output": fmt.Sprintf("seamlessly hot-updated %d remote node pool(s)", updated)})
		return
	}
	out, err := nikkiExecCombined(ctx, "/etc/init.d/nikki", "update_subscription", "main")
	if err != nil {
		a.recordAudit("operation", "warn", "Nikki subscription update failed", map[string]string{"action": action, "client": requestClientIP(r)})
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "output": string(out), "error": "Nikki subscription update failed"})
		return
	}
	out2, err2 := nikkiExecCombined(ctx, "/etc/init.d/nikki", "restart")
	a.recordAudit("operation", "notice", "Nikki subscription update and restart", map[string]string{"action": action, "ok": fmt.Sprintf("%t", err2 == nil), "client": requestClientIP(r)})
	if err2 != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "Nikki restart failed", "output": string(out) + "\n" + string(out2)})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "output": string(out) + "\n" + string(out2)})
}

func (h nikkiRoutes) refreshMihomoProxyProviders(ctx context.Context) (updated, failed int) {
	ob := opsBridge(h)
	resp, err := ob.mihomoReqCtx(ctx, http.MethodGet, "/providers/proxies", nil)
	if err != nil {
		return 0, 1
	}
	var pr struct {
		Providers map[string]struct {
			VehicleType string `json:"vehicleType"`
		} `json:"providers"`
	}
	rawProviders, readErr := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	_ = resp.Body.Close()
	if readErr != nil {
		log.Printf("nikki: read proxy providers failed: %v", readErr)
		return 0, 1
	}
	if err := json.Unmarshal(rawProviders, &pr); err != nil {
		log.Printf("nikki: decode proxy providers failed: %v", err)
		return 0, 1
	}
	for name, p := range pr.Providers {
		if !strings.EqualFold(p.VehicleType, "HTTP") {
			continue
		}
		r2, e2 := ob.mihomoReqCtx(ctx, http.MethodPut, "/providers/proxies/"+url.PathEscape(name), nil)
		if e2 != nil {
			failed++
			continue
		}
		_ = r2.Body.Close()
		if r2.StatusCode < 400 {
			updated++
		} else {
			failed++
		}
	}
	return updated, failed
}

func (h nikkiRoutes) handleNikkiRules(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		h.handleNikkiRulesGet(w)
		return
	}
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed, "method not allowed")
		return
	}
	if splitGateway() {
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeUnavailable, "Split gateway mode: the proxy core (Nikki/Mihomo) is not deployed on the app host")
		return
	}
	h.handleNikkiRulesPost(w, r)
}

func (h nikkiRoutes) handleNikkiRulesGet(w http.ResponseWriter) {
	h.a.ops.nikkiMu.Lock()
	rules, ver, err := readNikkiCustomRulesWithVersion()
	h.a.ops.nikkiMu.Unlock()
	if err != nil {
		log.Printf("nikki: read custom rules failed: %v", err)
		writeAPIError(w, http.StatusInternalServerError, httpx.CodeInternalError, "failed to read Nikki custom rules")
		return
	}
	writeJSON(w, map[string]any{"ok": true, "rules": rules, "version": ver})
}

func (h nikkiRoutes) handleNikkiRulesPost(w http.ResponseWriter, r *http.Request) {
	a := h.a
	var body struct {
		Rules   []string `json:"rules"`
		Version string   `json:"version"`
	}
	if err := decodeJSONBody(w, r, &body, safeops.MaxConfig); err != nil {
		writeDecodeJSONError(w, err, "bad json")
		return
	}
	if r.Context().Err() != nil {
		return
	}
	a.ops.nikkiMu.Lock()
	defer a.ops.nikkiMu.Unlock()
	if r.Context().Err() != nil {
		return
	}
	markerPath := (opsBridge{a}).nikkiPendingRollbackPath()
	// Never overwrite an unrecovered rollback backup from a previously failed transaction.
	if _, statErr := os.Stat(markerPath); statErr == nil {
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeRollbackPending, "an unrestored Nikki rollback backup marker exists, please inspect /etc/nikki/mixin.yaml before saving")
		return
	} else if !os.IsNotExist(statErr) {
		log.Printf("nikki: stat rollback marker failed: %v", statErr)
		writeAPIError(w, http.StatusInternalServerError, httpx.CodeInternalError, "failed to check the rollback marker")
		return
	}

	curRaw, err := safeops.Read("/etc/nikki/mixin.yaml", safeops.MaxConfig)
	if err != nil {
		log.Printf("nikki: read mixin failed: %v", err)
		writeAPIError(w, http.StatusInternalServerError, httpx.CodeInternalError, "cannot read the Nikki configuration")
		return
	}
	next, err := renderNikkiRules(curRaw, body.Rules, body.Version)
	if err != nil {
		if strings.HasPrefix(err.Error(), "CONFLICT:") {
			rules, ver, _ := readNikkiCustomRulesWithVersion()
			writeJSONStatus(w, http.StatusConflict, map[string]any{
				"ok":      false,
				"code":    httpx.CodeConflict,
				"error":   "CONFLICT: the rule was modified in another window, please refresh and retry",
				"rules":   rules,
				"version": ver,
			})
		} else {
			msg := "invalid rule format"
			switch {
			case strings.Contains(err.Error(), "missing required rules version"):
				msg = "missing rule version information, please refresh the rules and retry"
			case strings.Contains(err.Error(), "control characters"):
				msg = "the rule contains illegal control characters"
			case strings.Contains(err.Error(), "invalid rule format"):
				msg = "invalid rule format, expected TYPE,VALUE,POLICY"
			default:
				log.Printf("nikki: render rules failed: %v", err)
			}
			writeAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, msg)
		}
		return
	}
	a.recordAudit("operation", "notice", fmt.Sprintf("commit Nikki custom rule changes (%d entries)", len(body.Rules)), map[string]string{
		"rules":  fmt.Sprintf("%d", len(body.Rules)),
		"client": requestClientIP(r),
	})
	svc := safeops.Service{Name: "nikki"}
	(opsBridge{a}).stageConfig(w, r, svc, svc, curRaw, next)
}
