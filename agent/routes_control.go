package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"homelab-agent/internal/httpx"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Durations offered by the console. Anything else is rejected.
var ctlDurations = map[string]int64{"15m": 900, "1h": 3600, "forever": 0}

type ctlRequest struct {
	Action   string `json:"action"`
	MAC      string `json:"mac"`
	Duration string `json:"duration"`
	Role     string `json:"role"`
	Proto    string `json:"proto"`
	ExtPort  int    `json:"extPort"`
	Ticket   string `json:"ticket"`
}

// params is the canonical form a ticket is bound to.
func (q ctlRequest) params() (string, bool) {
	switch q.Action {
	case ctlModePause, ctlModeLAN:
		_, ok := ctlDurations[q.Duration]
		return upperMAC(q.MAC) + "|" + q.Duration, ok && upperMAC(q.MAC) != ""
	case "emergency":
		return upperMAC(q.MAC), q.MAC == "" || upperMAC(q.MAC) != ""
	case "clear":
		return "", true
	case "upnp-revoke":
		p := strings.ToUpper(q.Proto)
		return p + "|" + strconv.Itoa(q.ExtPort), (p == "TCP" || p == "UDP") && q.ExtPort >= 1 && q.ExtPort <= 65535
	}
	return "", false
}

// ctlRestricts reports whether a control write adds to what is limited. Those
// share the network-change slot and wait for a pending change to be settled.
// Releasing, clearing and the rescue page never pass through here.
func ctlRestricts(r *http.Request) bool {
	switch r.URL.Path {
	case "/api/v1/policy/device-control":
		return true
	case "/api/v1/control/emergency":
		return true
	case "/api/v1/control/device":
		if r.Body == nil {
			return false
		}
		// Peek at what the handler will decode, then hand the same bytes on.
		head, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(head), r.Body), r.Body}
		var q ctlRequest
		return json.Unmarshal(head, &q) == nil && (q.Action == ctlModePause || q.Action == ctlModeLAN)
	}
	return false
}

func ctlFail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errCtlUnsupported):
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeUnavailable, "Split gateway mode: device controls are disabled (the gateway is a separate device)")
	case errors.Is(err, errCtlUnavailable):
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeUnavailable, "gateway only")
	case errors.Is(err, errCtlDisarmed):
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeDisarmed, "control writes are not open yet")
	case errors.Is(err, errCtlBusy):
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeBusy, "another change is being processed, please retry")
	case errors.Is(err, errCtlImmune):
		writeAPIError(w, http.StatusForbidden, httpx.CodeForbidden, "the gateway, access points and the current operating device cannot be restricted")
	case errors.Is(err, errCtlOperator):
		writeAPIError(w, http.StatusForbidden, httpx.CodeOperatorUnverified, "cannot verify the current operating device")
	case errors.Is(err, errCtlTicket):
		writeAPIError(w, http.StatusForbidden, httpx.CodeInvalidTicket, "the confirmation expired, please perform the operation again")
	case errors.Is(err, errCtlFull):
		writeAPIError(w, http.StatusConflict, httpx.CodeLimitReached, "the restricted device count reached the limit")
	case errors.Is(err, errCtlKernel):
		writeAPIError(w, http.StatusConflict, httpx.CodeKernelError, "kernel state unknown, please retry lifting")
	case errors.Is(err, errCtlGuardLost):
		writeAPIError(w, http.StatusConflict, httpx.CodeGuardLost, "all restrictions were lifted, but management-entrance protection could not be kept")
	default:
		log.Printf("control: operation failed: %v", err)
		writeAPIError(w, http.StatusConflict, httpx.CodeConflict, "the device control operation did not complete")
	}
}

func writeControlDeviceBookErr(w http.ResponseWriter, opName string, err error) {
	switch err.Error() {
	case "invalid parameters":
		writeAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, "invalid parameters")
	case "the tag count reached the limit":
		writeAPIError(w, http.StatusBadRequest, httpx.CodeLimitReached, "the tag count reached the limit")
	default:
		log.Printf("control: %s failed: %v", opName, err)
		writeAPIError(w, http.StatusInternalServerError, httpx.CodeInternalError, "failed to save the device state")
	}
}

func upnpRevokeUserMsg(err error) (string, bool) {
	switch err.Error() {
	case "invalid parameters",
		"abnormal lease file location",
		"lease unreadable",
		"the mapping no longer exists",
		"the lease was just updated, nothing changed, please retry",
		"lease write failed, nothing changed",
		"the service restart failed, the lease cannot be safely restored, please check miniupnpd",
		"the service restart failed, lease restoration unconfirmed, please check miniupnpd",
		"the service restart failed, the lease file was restored, please verify the service and mapping state",
		"the service was restarted, but whether the mapping disappeared could not be re-verified",
		"the service was restarted, but the mapping still exists":
		return err.Error(), true
	default:
		return "", false
	}
}

type controlRoutes struct{ deps policyRoutesDeps }

func (h controlRoutes) register(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/control/status", h.handleControlStatus)

	// Step one: the server names what will happen and hands out a ticket for exactly that.
	mux.HandleFunc("/api/v1/control/prepare", h.controlPost(h.handleControlPrepare))
	mux.HandleFunc("/api/v1/control/device", h.controlPost(h.handleControlDevice))
	mux.HandleFunc("/api/v1/control/emergency", h.controlPost(h.handleControlEmergency))
	mux.HandleFunc("/api/v1/control/clear", h.controlPost(h.handleControlClear))
	mux.HandleFunc("/api/v1/control/wol", h.controlPost(h.handleControlWOL))
	mux.HandleFunc("/api/v1/control/role", h.controlPost(h.handleControlRole))
	mux.HandleFunc("/api/v1/control/trust", h.controlPost(h.handleControlTrust))

	diagSlot := make(chan struct{}, 1)
	mux.HandleFunc("/api/v1/control/diagnose", func(w http.ResponseWriter, r *http.Request) {
		h.handleControlDiagnose(w, r, diagSlot)
	})

	// Under /api/v1/system/ so it shares the single network-change slot.
	mux.HandleFunc("/api/v1/system/sqm-mode", h.deps.HandleSQMMode)

	mux.HandleFunc("/api/v1/control/upnp", h.handleControlUPnP)
	mux.HandleFunc("/api/v1/control/upnp/revoke", h.controlPost(h.handleControlUPnPRevoke))
}

func (h controlRoutes) controlPost(fn func(w http.ResponseWriter, r *http.Request, q ctlRequest, op ctlOperator)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed, "method not allowed")
			return
		}
		ctl := h.deps.Control()
		if ctl == nil {
			ctlFail(w, errCtlUnavailable)
			return
		}
		if s := activeSite(); s != nil && s.ControlsDisabled() {
			ctlFail(w, errCtlUnsupported)
			return
		}
		var q ctlRequest
		if err := decodeJSONBody(w, r, &q, 4096); err != nil {
			writeDecodeJSONError(w, err, "bad json")
			return
		}
		// Lifting limits never depends on identifying the caller.
		op, _ := ctl.operator(r, true)
		fn(w, r, q, op)
	}
}

// redeemControlTicket enforces the server side of the two-step confirmation.
func (h controlRoutes) redeemControlTicket(w http.ResponseWriter, q ctlRequest, op ctlOperator) bool {
	params, ok := q.params()
	if !ok {
		writeAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, "invalid parameters")
		return false
	}
	if err := h.deps.Control().Redeem(q.Ticket, q.Action, params, op.IP); err != nil {
		ctlFail(w, err)
		return false
	}
	return true
}

// auditControlAction records restrictions and their release with the device they touch.
func (h controlRoutes) auditControlAction(level, summary string, q ctlRequest, op ctlOperator, err error) {
	f := map[string]string{"action": q.Action, "client": op.IP, "status": "ok"}
	if mac := upperMAC(q.MAC); mac != "" {
		f["target"] = mac
	}
	if err != nil {
		level, f["status"], f["reason"] = "warn", "failed", err.Error()
		summary += "not executed"
	}
	h.deps.RecordAudit("operation", level, summary, f)
}

func (h controlRoutes) writeControlResult(w http.ResponseWriter, op ctlOperator, err error) {
	if err != nil {
		ctlFail(w, err)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "status": h.deps.Control().Status(op)})
}

func (h controlRoutes) handleControlStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed, "method not allowed")
		return
	}
	ctl := h.deps.Control()
	if ctl == nil {
		ctlFail(w, errCtlUnavailable)
		return
	}
	op, _ := ctl.operator(r, false)
	writeJSON(w, ctl.Status(op))
}

func (h controlRoutes) handleControlPrepare(w http.ResponseWriter, _ *http.Request, q ctlRequest, op ctlOperator) {
	ctl := h.deps.Control()
	params, ok := q.params()
	if !ok {
		writeAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, "invalid parameters")
		return
	}
	if q.Action != "clear" && op.Unverified {
		ctlFail(w, errCtlOperator)
		return
	}
	if q.Action == ctlModePause || q.Action == ctlModeLAN {
		if mac := upperMAC(q.MAC); ctl.topology().immune(mac) || mac == op.MAC {
			ctlFail(w, errCtlImmune)
			return
		}
	}
	if q.Action != "clear" && !ctl.armed() {
		ctlFail(w, errCtlDisarmed)
		return
	}
	ticket, err := ctl.Issue(q.Action, params, op.IP)
	if err != nil {
		log.Printf("control: issue ticket failed: %v", err)
		writeAPIError(w, http.StatusInternalServerError, httpx.CodeInternalError, "cannot issue the confirmation")
		return
	}
	writeJSON(w, map[string]any{"ticket": ticket, "expiresIn": int(ctlTicketTTL / time.Second)})
}

func (h controlRoutes) handleControlDevice(w http.ResponseWriter, r *http.Request, q ctlRequest, op ctlOperator) {
	ctl := h.deps.Control()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
	defer cancel()
	if q.Action == "release" {
		err := ctl.Release(ctx, op, q.MAC)
		h.auditControlAction("notice", "lift device restriction", q, op, err)
		h.writeControlResult(w, op, err)
		return
	}
	if q.Action != ctlModePause && q.Action != ctlModeLAN {
		writeAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, "invalid operation")
		return
	}
	if !h.redeemControlTicket(w, q, op) {
		return
	}
	err := ctl.Restrict(ctx, op, q.MAC, q.Action, ctlDurations[q.Duration])
	summary := "pause device internet"
	if q.Action == ctlModeLAN {
		summary = "device LAN only"
	}
	h.auditControlAction("warn", summary, q, op, err)
	h.writeControlResult(w, op, err)
}

func (h controlRoutes) handleControlEmergency(w http.ResponseWriter, r *http.Request, q ctlRequest, op ctlOperator) {
	q.Action = "emergency"
	if !h.redeemControlTicket(w, q, op) {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
	defer cancel()
	err := h.deps.Control().Emergency(ctx, op, q.MAC)
	h.auditControlAction("warn", "temporarily lift the device restriction for 1 hour", q, op, err)
	h.writeControlResult(w, op, err)
}

func (h controlRoutes) handleControlClear(w http.ResponseWriter, r *http.Request, q ctlRequest, op ctlOperator) {
	q.Action = "clear"
	if !h.redeemControlTicket(w, q, op) {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
	defer cancel()
	_, err := h.deps.Control().Clear(ctx)
	h.auditControlAction("warn", "clear all device restrictions", q, op, err)
	h.writeControlResult(w, op, err)
}

func (h controlRoutes) handleControlWOL(w http.ResponseWriter, r *http.Request, q ctlRequest, _ ctlOperator) {
	ctl := h.deps.Control()
	mac := upperMAC(q.MAC)
	if mac == "" {
		writeAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, "invalid parameters")
		return
	}
	if ctl.run == nil || ctl.run.wake == nil {
		ctlFail(w, errCtlUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := ctl.run.wake(ctx, mac); err != nil {
		log.Printf("control: wake %s failed: %v", mac, err)
		writeAPIError(w, http.StatusInternalServerError, httpx.CodeInternalError, "wake packet send failed")
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (h controlRoutes) handleControlRole(w http.ResponseWriter, _ *http.Request, q ctlRequest, op ctlOperator) {
	if err := h.deps.Control().devices.SetRole(q.MAC, q.Role); err != nil {
		writeControlDeviceBookErr(w, "set role", err)
		return
	}
	h.writeControlResult(w, op, nil)
}

func (h controlRoutes) handleControlTrust(w http.ResponseWriter, _ *http.Request, q ctlRequest, op ctlOperator) {
	ctl := h.deps.Control()
	if err := ctl.devices.Trust(q.MAC, q.Role); err != nil {
		writeControlDeviceBookErr(w, "trust", err)
		return
	}
	h.writeControlResult(w, op, nil)
}

func (h controlRoutes) handleControlDiagnose(w http.ResponseWriter, r *http.Request, diagSlot chan struct{}) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed, "method not allowed")
		return
	}
	q := r.URL.Query()
	mac, ip, domain := upperMAC(q.Get("mac")), strings.TrimSpace(q.Get("ip")), strings.ToLower(strings.TrimSpace(q.Get("domain")))
	if (q.Get("mac") != "" && mac == "") || (ip != "" && net.ParseIP(ip) == nil) ||
		(domain != "" && (len(domain) > 253 || !diagDomainRe.MatchString(domain))) || (mac == "" && ip == "" && domain == "") {
		writeAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, "please enter a device or domain")
		return
	}
	select {
	case diagSlot <- struct{}{}:
		defer func() { <-diagSlot }()
	default:
		writeAPIError(w, http.StatusTooManyRequests, httpx.CodeBusy, "diagnosis in progress")
		return
	}
	writeJSON(w, h.deps.DiagnoseConnectivity(r.Context(), mac, ip, domain))
}

func (h controlRoutes) handleControlUPnP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed, "method not allowed")
		return
	}
	if !installedRouter {
		ctlFail(w, errCtlUnavailable)
		return
	}
	st := h.deps.UPnPStatus(r.Context())
	if !st.Known {
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "incomplete UPnP lease read")
		return
	}
	writeJSON(w, st)
}

func (h controlRoutes) handleControlUPnPRevoke(w http.ResponseWriter, r *http.Request, q ctlRequest, op ctlOperator) {
	q.Action = "upnp-revoke"
	if !h.redeemControlTicket(w, q, op) {
		return
	}
	if !h.deps.Control().armed() {
		ctlFail(w, errCtlDisarmed)
		return
	}
	upnpMu.Lock()
	defer upnpMu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 15*time.Second)
	defer cancel()
	if err := systemUPnP().revoke(ctx, q.Proto, q.ExtPort); err != nil {
		if msg, ok := upnpRevokeUserMsg(err); ok {
			writeAPIError(w, http.StatusConflict, httpx.CodeConflict, msg)
			return
		}
		log.Printf("control: upnp revoke %s:%d failed: %v", q.Proto, q.ExtPort, err)
		writeAPIError(w, http.StatusConflict, httpx.CodeConflict, "failed to revoke the UPnP mapping")
		return
	}
	writeJSON(w, map[string]any{"ok": true, "upnp": h.deps.UPnPStatus(r.Context())})
}
