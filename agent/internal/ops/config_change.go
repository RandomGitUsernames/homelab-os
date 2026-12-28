package ops

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"homelab-agent/internal/httpx"
	"homelab-agent/internal/model"
	"homelab-agent/internal/safeops"
	"homelab-agent/internal/sysx"
)

// ConfigHooks supplies router/guardian/UCI hooks so tests can inject doubles without globals.
type ConfigHooks struct {
	InstalledRouter func() bool
	StoreFactory    func() *safeops.Store
	GuardianAlive   func() bool
	GuardianReload  func(context.Context, safeops.Service, bool) error
	GuardianVerify  func(string) bool
	UCIExecRun      func(context.Context, ...string) error
	UCIExecOutput   func(context.Context, ...string) ([]byte, error)
	VerifyTimeout   time.Duration
	VerifyTick      time.Duration

	RecoverConfig      func(store *safeops.Store, id, name, why string) (text, level string, restored bool)
	SetAuditOutcome    func(ctx context.Context, suffix, level string)
	WaitMihomoHealthy  func(timeout time.Duration) bool
	NoteSafeopsPending func(id, name string)
	AuditSettled       func(id, name, outcome, level string)
	ReadNikkiRules     func() ([]string, string, error)
	RefreshSQMState    func() model.SQMTelemetry
	TriggerTelemetry   func()
	AuditWrites        func(http.Handler) http.Handler
	CtlRestricts       func(*http.Request) bool
}

func (h ConfigHooks) uciOutput(ctx context.Context, args ...string) ([]byte, error) {
	if h.UCIExecOutput != nil {
		return h.UCIExecOutput(ctx, args...)
	}
	return sysx.Command(ctx, "uci", args...).Output()
}

func (h ConfigHooks) verifyTimeout() time.Duration {
	if h.VerifyTimeout > 0 {
		return h.VerifyTimeout
	}
	return 5 * time.Second
}

func (h ConfigHooks) verifyTick() time.Duration {
	if h.VerifyTick > 0 {
		return h.VerifyTick
	}
	return 150 * time.Millisecond
}

// CleanUCI verifies there are no uncommitted UCI changes for the package.
func CleanUCI(name string, uciOutput func(context.Context, ...string) ([]byte, error)) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if uciOutput == nil {
		uciOutput = func(c context.Context, args ...string) ([]byte, error) {
			return sysx.Command(c, "uci", args...).Output()
		}
	}
	b, err := uciOutput(ctx, "changes", name)
	return err == nil && len(bytes.TrimSpace(b)) == 0
}

// StageUCI prepares UCI edits entirely in private storage.
func StageUCI(ctx context.Context, name string, before []byte, ops [][]string, uciRun func(context.Context, ...string) error) ([]byte, error) {
	if name != "dhcp" && name != "sqm" && name != "firewall" {
		return nil, safeops.ErrStale
	}
	if uciRun == nil {
		uciRun = func(c context.Context, args ...string) error {
			return sysx.Command(c, "uci", args...).Run()
		}
	}
	dir, err := os.MkdirTemp("", "homelab-config-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	for _, d := range []string{"delta", "override"} {
		if err = os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			return nil, err
		}
	}
	const fixture = "hlcandidate"
	file := filepath.Join(dir, fixture)
	if err = os.WriteFile(file, before, 0o600); err != nil {
		return nil, err
	}
	base := []string{"-c", dir, "-C", filepath.Join(dir, "override"), "-t", filepath.Join(dir, "delta")}
	for _, op := range append(ops, []string{"commit", fixture}) {
		if len(op) != 2 {
			return nil, safeops.ErrStale
		}
		if op[0] != "commit" {
			if !strings.HasPrefix(op[1], name+".") {
				return nil, safeops.ErrStale
			}
			op = []string{op[0], fixture + strings.TrimPrefix(op[1], name)}
		}
		if err = uciRun(ctx, append(base, op...)...); err != nil {
			return nil, err
		}
	}
	return safeops.Read(file, safeops.MaxConfig)
}

func SafeopsErrorMessage(err error, fallback string) string {
	switch {
	case errors.Is(err, safeops.ErrBusy):
		return "there is a pending network change"
	case errors.Is(err, safeops.ErrDrift):
		return "the configuration was changed elsewhere, not overwritten"
	case errors.Is(err, safeops.ErrStale):
		return "the change expired or verification has not completed"
	case errors.Is(err, safeops.ErrManual):
		return "the original configuration was written back, service recovery needs manual checking"
	default:
		return fallback
	}
}

func cmdOutputTimeout(d time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return sysx.Command(ctx, name, args...).Output()
}

func StageConfig(w http.ResponseWriter, r *http.Request, old, next safeops.Service, before, after []byte, h ConfigHooks) {
	if h.InstalledRouter == nil || !h.InstalledRouter() || h.GuardianAlive == nil || !h.GuardianAlive() || r.Context().Err() != nil {
		httpx.WriteAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "the protection service is unavailable")
		return
	}
	if old.Name != "nikki" && !CleanUCI(old.Name, h.uciOutput) {
		httpx.WriteAPIError(w, http.StatusConflict, httpx.CodeConflict, "there is uncommitted configuration")
		return
	}
	st := h.StoreFactory()
	id, err := st.Apply(old, before, after)
	if err != nil {
		log.Printf("stageConfig apply failed (%s): %v", old.Name, err)
		if id != "" {
			text, level, _ := h.RecoverConfig(st, id, old.Name, "configuration write failed")
			if h.SetAuditOutcome != nil {
				h.SetAuditOutcome(r.Context(), "write failed, "+text, level)
			}
			httpx.WriteAPIError(w, http.StatusConflict, httpx.CodeConflict, "configuration write failed, "+text)
			return
		}
		httpx.WriteAPIError(w, http.StatusConflict, httpx.CodeConflict, SafeopsErrorMessage(err, "failed to apply the configuration change"))
		return
	}
	rollback, failMsg, failCode, failErrCode := true, "", http.StatusServiceUnavailable, httpx.CodeServiceUnavailable
	defer func() {
		if !rollback {
			return
		}
		text, level, _ := h.RecoverConfig(st, id, old.Name, "the change did not pass verification")
		if h.SetAuditOutcome != nil {
			h.SetAuditOutcome(r.Context(), "did not pass verification, "+text, level)
		}
		if failMsg != "" {
			httpx.WriteAPIError(w, failCode, failErrCode, failMsg+"，"+text)
		}
	}()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 16*time.Second)
	defer cancel()
	err = h.GuardianReload(ctx, next, false)
	if err == nil && next.Name == "dhcp" {
		time.Sleep(600 * time.Millisecond)
		out, e := cmdOutputTimeout(2*time.Second, "/etc/init.d/dnsmasq", "status")
		if e != nil || !strings.Contains(strings.ToLower(string(out)), "running") {
			err = safeops.ErrStale
		}
	}
	if err != nil || ctx.Err() != nil || r.Context().Err() != nil || !h.WaitMihomoHealthy(4*time.Second) || st.Ready(id) != nil {
		failMsg = "service verification failed"
		return
	}
	deadline := time.NewTimer(h.verifyTimeout())
	defer deadline.Stop()
	tick := time.NewTicker(h.verifyTick())
	defer tick.Stop()
	for !h.GuardianVerify(id) {
		select {
		case <-r.Context().Done():
			return
		case <-deadline.C:
			failMsg = "line verification failed"
			return
		case <-tick.C:
		}
	}
	p, err := st.Pending()
	if err != nil || p.ID != id || p.Remaining < 3 || !p.Ready {
		failMsg, failCode, failErrCode = "the confirmation window expired", http.StatusConflict, httpx.CodeConflict
		return
	}
	rollback = false
	if h.NoteSafeopsPending != nil {
		h.NoteSafeopsPending(p.ID, p.Name)
	}
	httpx.WriteJSONStatus(w, http.StatusAccepted, map[string]any{"pending": p})
}

func RegisterRecoveryRoutes(mux *http.ServeMux, hooksFn func() ConfigHooks) {
	mux.HandleFunc("GET /api/v1/recovery", func(w http.ResponseWriter, r *http.Request) {
		HandleRecoveryGet(w, r, hooksFn())
	})
	mux.HandleFunc("POST /api/v1/recovery", func(w http.ResponseWriter, r *http.Request) {
		HandleRecoveryPost(w, r, hooksFn())
	})
}

func HandleRecoveryGet(w http.ResponseWriter, _ *http.Request, h ConfigHooks) {
	if h.InstalledRouter == nil || !h.InstalledRouter() {
		httpx.WriteAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "gateway only")
		return
	}
	st := h.StoreFactory()
	alive := h.GuardianAlive != nil && h.GuardianAlive()
	if !st.HasPending() {
		httpx.WriteJSON(w, map[string]any{"pending": false, "guardianAlive": alive})
		return
	}
	p, err := st.Pending()
	if err != nil {
		httpx.WriteAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "please check the restore record")
		return
	}
	httpx.WriteJSON(w, map[string]any{
		"pending":       true,
		"guardianAlive": alive,
		"name":          p.Name,
		"remaining":     p.Remaining,
		"restoring":     p.Restoring,
		"manual":        p.Manual,
	})
}

func HandleRecoveryPost(w http.ResponseWriter, r *http.Request, h ConfigHooks) {
	if h.InstalledRouter == nil || !h.InstalledRouter() {
		httpx.WriteAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "gateway only")
		return
	}
	var cmd struct {
		ID     string `json:"id"`
		Action string `json:"action"`
	}
	if httpx.DecodeJSONBody(w, r, &cmd, 4096) != nil || len(cmd.ID) != 32 {
		httpx.WriteAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, "invalid change")
		return
	}
	st := h.StoreFactory()
	switch cmd.Action {
	case "undo":
		handleRecoveryUndo(w, r, st, cmd.ID, h)
	case "confirm":
		handleRecoveryConfirm(w, r, st, cmd.ID, h)
	default:
		httpx.WriteAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, "invalid operation")
	}
}

func handleRecoveryUndo(w http.ResponseWriter, r *http.Request, st *safeops.Store, id string, h ConfigHooks) {
	p, err := st.Pending()
	if err != nil || p.ID != id || !p.Ready {
		httpx.WriteAPIError(w, http.StatusConflict, httpx.CodeConflict, "the change does not exist or is still processing")
		return
	}
	if text, _, ok := h.RecoverConfig(st, id, p.Name, "manual restore"); !ok {
		if h.SetAuditOutcome != nil {
			h.SetAuditOutcome(r.Context(), ", manual restoration failed", "warn")
		}
		httpx.WriteAPIError(w, http.StatusConflict, httpx.CodeConflict, text)
		return
	}
	if h.SetAuditOutcome != nil {
		h.SetAuditOutcome(r.Context(), ", manually restored", "warn")
	}
	httpx.WriteJSON(w, map[string]any{"ok": false, "rolledBack": true, "error": "restored"})
}

func handleRecoveryConfirm(w http.ResponseWriter, r *http.Request, st *safeops.Store, id string, h ConfigHooks) {
	p, err := st.Pending()
	if err != nil || p.ID != id || !p.Ready {
		httpx.WriteAPIError(w, http.StatusConflict, httpx.CodeConflict, "the change expired")
		return
	}
	if !h.GuardianAlive() || !h.GuardianVerify(id) || !h.WaitMihomoHealthy(2*time.Second) || r.Context().Err() != nil {
		text, _, _ := h.RecoverConfig(st, id, p.Name, "line verification failed at confirmation")
		httpx.WriteAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "line verification failed, "+text)
		return
	}
	if err = st.Confirm(id); err != nil {
		log.Printf("handleRecoveryConfirm failed (%s): %v", p.Name, err)
		httpx.WriteAPIError(w, http.StatusConflict, httpx.CodeConflict, SafeopsErrorMessage(err, "failed to confirm the network change"))
		return
	}
	if h.AuditSettled != nil {
		h.AuditSettled(id, p.Name, "the change is confirmed and kept", "info")
	}
	if h.SetAuditOutcome != nil {
		h.SetAuditOutcome(r.Context(), ", confirmed and kept", "info")
	}
	out := map[string]any{"ok": true}
	switch p.Name {
	case "nikki":
		if h.ReadNikkiRules != nil {
			if rules, ver, e := h.ReadNikkiRules(); e == nil {
				out["rules"], out["version"] = rules, ver
			}
		}
	case "sqm":
		if h.RefreshSQMState != nil {
			out["sqm"] = h.RefreshSQMState()
		}
	}
	if h.TriggerTelemetry != nil {
		h.TriggerTelemetry()
	}
	httpx.WriteJSON(w, out)
}

func NetworkChangesMiddleware(next http.Handler, hooksFn func() ConfigHooks) http.Handler {
	slot := make(chan struct{}, 1)
	if h := hooksFn(); h.AuditWrites != nil {
		next = h.AuditWrites(next)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := hooksFn()
		path := r.URL.Path
		restricted := h.CtlRestricts != nil && h.CtlRestricts(r)
		if r.Method == http.MethodPost && (path == "/api/v1/service" || path == "/api/v1/dhcp/static" || strings.HasPrefix(path, "/api/v1/nikki/") ||
			strings.HasPrefix(path, "/api/v1/system/") && path != "/api/v1/system/fan" && path != "/api/v1/system/ota" || restricted) {
			select {
			case slot <- struct{}{}:
				defer func() { <-slot }()
			default:
				httpx.WriteAPIError(w, http.StatusConflict, httpx.CodeConflict, "the network configuration is changing")
				return
			}
			if h.InstalledRouter != nil && h.InstalledRouter() && safeops.Installed(nil).HasPending() {
				httpx.WriteAPIError(w, http.StatusConflict, httpx.CodeConflict, "please handle the pending network change first")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
