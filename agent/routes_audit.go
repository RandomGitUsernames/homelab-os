package main

import (
	"context"
	"errors"
	"homelab-agent/internal/httpx"
	"homelab-agent/internal/safeops"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type auditRoutes struct{ a *Agent }

func (h auditRoutes) register(mux *http.ServeMux) {
	a := h.a
	mux.HandleFunc("/api/v1/audit", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeAPIError(w, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed, "method not allowed")
			return
		}
		t := a.toolbox()
		if !trySlot(t.auditReadSlots) {
			busy(w, "reading is busy, please retry later")
			return
		}
		defer func() { <-t.auditReadSlots }()
		now := time.Now().UnixMilli()
		q := auditQuery{Text: r.URL.Query().Get("q"), Until: now, Since: now - 86400_000, Before: r.URL.Query().Get("before")}
		oldest := now - int64(auditKeepDays)*86400_000
		if v, err := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64); err == nil {
			q.Since = v
		}
		if v, err := strconv.ParseInt(r.URL.Query().Get("until"), 10, 64); err == nil && v > 0 && v < now {
			q.Until = v
		}
		q.Since = max(q.Since, oldest)
		if q.Since > q.Until || len(q.Before) > 32 {
			writeAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, "invalid time range")
			return
		}
		if c := r.URL.Query().Get("category"); c != "" {
			if !auditCategoryName.MatchString(c) {
				writeAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, "invalid category")
				return
			}
			q.Category = c
		}
		if lv := r.URL.Query().Get("level"); lv != "" {
			q.Levels = map[string]bool{}
			for _, s := range strings.Split(lv, ",") {
				if !auditLevels[s] {
					writeAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, "invalid level")
					return
				}
				q.Levels[s] = true
			}
		}
		if q.Limit, _ = strconv.Atoi(r.URL.Query().Get("limit")); q.Limit > 200 {
			q.Limit = 50
		}
		writeJSON(w, t.audit.query(q))
	})
}

// ---- existing event sources ----

var auditedWrites = map[string][2]string{
	"/api/v1/notify":                       {"save notification configuration", "info"},
	"/api/v1/notify/test":                  {"send test notification", "info"},
	"/api/v1/bluetooth/alias":              {"save Bluetooth device alias", "info"},
	"/api/v1/service":                      {"system service operation", "notice"},
	"/api/v1/dhcp/static":                  {"DHCP static binding change", "notice"},
	"/api/v1/nikki/action":                 {"Nikki service operation", "notice"},
	"/api/v1/nikki/rules":                  {"proxy rule change", "notice"},
	"/api/v1/system/sqm":                   {"SQM queue change", "notice"},
	"/api/v1/system/wan-reconnect":         {"WAN redial", "warn"},
	"/api/v1/system/reboot":                {"main router reboot", "warn"},
	"/api/v1/system/config-restore":        {"configuration restore point restoration", "warn"},
	"/api/v1/system/sqm-mode":              {"SQM mode change", "notice"},
	"/api/v1/system/dns-rewrites":          {"local DNS rewrite change", "notice"},
	"/api/v1/nikki/dns-rewrites":           {"sync local DNS rewrites to the proxy", "notice"},
	"/api/v1/control/wol":                  {"send wake packet", "info"},
	"/api/v1/control/upnp/revoke":          {"revoke UPnP mapping", "warn"},
	"/api/v1/control/role":                 {"device role change", "info"},
	"/api/v1/control/trust":                {"trust new device", "notice"},
	"/api/v1/system/port-forwards":         {"port forwarding rule change", "warn"},
	"/api/v1/autopilot/mode":               {"proxy auto-switch mode change", "notice"},
	"/api/v1/autopilot/lane-lock":          {"proxy auto-switch line lock change", "notice"},
	"/api/v1/files/delete":                 {"permanently delete files", "warn"},
	"/api/v1/files/batch-rename":           {"batch rename files", "notice"},
	"/api/v1/files/mkdir":                  {"New folder", "info"},
	"/api/v1/files/move":                   {"move files", "notice"},
	"/api/v1/files/upload":                 {"upload file", "info"},
	"/api/v1/floorplan/config":             {"update floorplan configuration", "info"},
	"/api/v1/floorplan/surveys":            {"change floorplan spot-test records", "info"},
	"/api/v1/floorplan/surveys/capture":    {"collect floorplan signal spot tests", "info"},
	"/api/v1/floorplan/surveys/mark-moved": {"mark floorplan spot-test records expired", "info"},
	"/api/v1/speed-history":                {"change speed test history records", "info"},
	"/api/v1/recovery":                     {"configuration change restore operation", "warn"},
	"/api/v1/auth/password":                {"change admin password", "notice"},
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}
func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }
func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// A status code can't tell "refused before anything changed" from "changed,
// then failed". A handler that knows better says so through the request.
type auditOutcome struct {
	mu            sync.Mutex
	suffix, level string
}
type auditOutcomeKey struct{}

// setAuditOutcome replaces the wrapper's guess for this request. An empty
// level keeps the endpoint's own. Outside an audited request it does nothing.
func setAuditOutcome(ctx context.Context, suffix, level string) {
	if o, ok := ctx.Value(auditOutcomeKey{}).(*auditOutcome); ok && suffix != "" {
		o.mu.Lock()
		o.suffix, o.level = suffix, level
		o.mu.Unlock()
	}
}

// Wraps the network write endpoints. Only the outcome is recorded, never the body.
func (h auditRoutes) auditWrites(next http.Handler) http.Handler {
	a := h.a
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		meta, ok := auditedWrites[r.URL.Path]
		if !ok || (r.Method != http.MethodPost && r.Method != http.MethodDelete && r.Method != http.MethodPut && r.Method != http.MethodPatch) {
			next.ServeHTTP(w, r)
			return
		}
		rec := &statusRecorder{ResponseWriter: w}
		said := &auditOutcome{}
		next.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), auditOutcomeKey{}, said)))
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		summary, level := meta[0], meta[1]
		said.mu.Lock()
		suffix, saidLevel := said.suffix, said.level
		said.mu.Unlock()
		switch {
		case suffix != "":
			summary = strings.TrimSpace(summary) + " " + strings.TrimSpace(suffix)
			if auditLevels[saidLevel] {
				level = saidLevel
			}
		case rec.status == http.StatusAccepted:
			summary += ", waiting for confirmation"
		case rec.status >= 400:
			summary = strings.TrimSpace(summary) + " not executed"
			if level == "notice" {
				level = "info"
			}
		}
		a.recordAudit("operation", level, summary, map[string]string{
			"path": r.URL.Path, "status": strconv.Itoa(rec.status), "client": requestClientIP(r),
		})
	})
}

func (h auditRoutes) auditAutopilot(ev AutopilotDecisionEvent) {
	a := h.a
	var summary, level string
	switch ev.Kind {
	case "switch", "protocol":
		if !ev.Applied {
			return
		}
		summary, level = "Auto-switch "+ev.Target, "notice"
	case "freeze":
		summary, level = "auto-switch freeze state changed", "warn"
	case "mode":
		summary, level = "Autopilot mode change", "notice"
	case "override":
		summary, level = "manual selection overrides auto-switch "+ev.Target, "info"
	default:
		return
	}
	a.recordAudit("autopilot", level, summary, map[string]string{
		"kind": ev.Kind, "target": ev.Target, "from": ev.From, "to": ev.To, "reason": ev.Reason,
	})
}

// The guardian rolls back on its own. Notice a pending change that vanished
// without the console confirming or undoing it.
type safeopsWatch struct {
	mu                     sync.Mutex
	pendingID, pendingName string
	settled                string // last ID resolved through this process
}

// What a failed safeops.Recover leaves behind, in words an administrator can act on.
func safeopsRecovery(err error) (state, text, level string) {
	switch {
	case err == nil:
		return "restored", "restored", "warn"
	case errors.Is(err, safeops.ErrManual):
		return "manual", "the original configuration was written back, service recovery needs manual checking", "critical"
	case errors.Is(err, safeops.ErrDrift):
		return "drift", "the configuration was changed elsewhere, not restored, manual checking required", "critical"
	case errors.Is(err, safeops.ErrBusy):
		return "retrying", "restoration incomplete, waiting for retry", "warn"
	case errors.Is(err, safeops.ErrStale):
		return "unknown", "the restore record expired or does not match, please verify the current configuration", "warn"
	}
	return "failed", "restoration failed, pending retry or manual checking", "critical"
}

// The journal reserves retries before reloading. Only a successful Recover
// proves that both the original file and the service have been restored.
func (h auditRoutes) recoverConfig(store *safeops.Store, id, name, why string) (text, level string, restored bool) {
	a := h.a
	err := store.Recover(id)
	state, text, level := safeopsRecovery(err)
	if err == nil {
		if why != "manual restore" {
			a.sub.notify.publish("rollback", id, "the configuration was rolled back automatically", "")
		}
		h.auditSafeopsSettled(id, name, why+"，"+text, level)
		return text, level, true
	}
	if pending, e := store.Pending(); e == nil && pending.ID == id {
		(toolsRoutes{a}).noteSafeopsPending(id, name)
		if state != "drift" && pending.Restoring {
			switch {
			case pending.Manual:
				state, text, level = safeopsRecovery(safeops.ErrManual)
			case errors.Is(err, safeops.ErrBusy):
				state, text = "restoring", "restoring or waiting for retry"
			default:
				state, text = "retrying", "restoration incomplete, waiting for retry"
			}
		}
	}
	a.recordAudit("safeops", level, why+"，"+text, map[string]string{"config": name, "id": id, "state": state})
	return text, level, false
}

// Only for a change that is really over: confirmed, or restored successfully.
func (h auditRoutes) auditSafeopsSettled(id, name, outcome, level string) {
	a := h.a
	t := a.toolbox()
	t.safeops.mu.Lock()
	t.safeops.settled = id
	t.safeops.mu.Unlock()
	a.recordAudit("safeops", level, outcome, map[string]string{"config": name, "id": id})
}
