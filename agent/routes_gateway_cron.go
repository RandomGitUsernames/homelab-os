package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"homelab-agent/internal/httpx"
	"homelab-agent/internal/sysx"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// =============================================================================
// 5. Crontab Management (/api/v1/system/crontab)
// =============================================================================

type cronJob struct {
	ID       string `json:"id"`
	LineNo   int    `json:"lineNo"`
	Schedule string `json:"schedule"`
	Command  string `json:"command"`
	Comment  string `json:"comment,omitempty"`
	Enabled  bool   `json:"enabled"`
	System   bool   `json:"system"`
}

type cronWriteReq struct {
	Action   string `json:"action"` // create, toggle, delete
	ID       string `json:"id"`
	Schedule string `json:"schedule"`
	Command  string `json:"command"`
	Comment  string `json:"comment"`
}

func cronJobID(lineNo int, schedule, command string) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%d|%s|%s", lineNo, schedule, command)))
	return hex.EncodeToString(h[:6])
}

func isSystemCronCommand(cmd string) bool {
	low := strings.ToLower(cmd)
	protected := []string{
		"dnsmasq-queries.log",
		"/etc/init.d/nikki",
		"homelab-",
		"acme.sh",
		"sysupgrade",
	}
	for _, p := range protected {
		if strings.Contains(low, p) {
			return true
		}
	}
	return false
}

func validateCronField(field string, minVal, maxVal int) bool {
	if !cronFieldRe.MatchString(field) {
		return false
	}
	for _, part := range strings.Split(field, ",") {
		rng, stepStr, hasStep := strings.Cut(part, "/")
		if hasStep {
			step, err := strconv.Atoi(stepStr)
			if err != nil || step < 1 || step > maxVal {
				return false
			}
		}
		if rng == "*" {
			continue
		}
		if aStr, bStr, isRange := strings.Cut(rng, "-"); isRange {
			a, err1 := strconv.Atoi(aStr)
			b, err2 := strconv.Atoi(bStr)
			if err1 != nil || err2 != nil || a < minVal || b > maxVal || a >= b {
				return false
			}
		} else {
			v, err := strconv.Atoi(rng)
			if err != nil || v < minVal || v > maxVal {
				return false
			}
		}
	}
	return true
}

func validateCronSchedule(raw string) (string, error) {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) != 5 {
		return "", errors.New("the cron expression must be the standard 5 fields (minute hour day month weekday)")
	}
	bounds := [5][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}
	for i, f := range fields {
		if !validateCronField(f, bounds[i][0], bounds[i][1]) {
			return "", fmt.Errorf("the %d-th expression segment %q is invalid", i+1, f)
		}
	}
	return strings.Join(fields, " "), nil
}

func splitCronLine(line string) (schedule, cmd, comment string, ok bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", "", "", false
	}
	// Consume exactly 5 whitespace-delimited fields while preserving command text.
	rest := trimmed
	parts := make([]string, 0, 5)
	for range 5 {
		rest = strings.TrimLeft(rest, " \t")
		idx := strings.IndexAny(rest, " \t")
		if idx <= 0 {
			return "", "", "", false
		}
		parts = append(parts, rest[:idx])
		rest = rest[idx:]
	}
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return "", "", "", false
	}
	sched := strings.Join(parts, " ")
	if _, err := validateCronSchedule(sched); err != nil {
		return "", "", "", false
	}
	// Extract trailing inline comment if preceded by space + #.
	if idx := strings.Index(rest, " #"); idx > 0 {
		comment = strings.TrimSpace(rest[idx+2:])
		rest = strings.TrimSpace(rest[:idx])
	}
	return sched, rest, comment, true
}

func parseCrontab(raw []byte) ([]string, []cronJob) {
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	jobs := make([]cronJob, 0)
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		enabled := true
		body := trimmed
		if strings.HasPrefix(trimmed, disabledPref) {
			enabled = false
			body = strings.TrimSpace(strings.TrimPrefix(trimmed, disabledPref))
		}
		sched, cmd, comment, ok := splitCronLine(body)
		if !ok {
			continue
		}
		jobs = append(jobs, cronJob{
			ID:       cronJobID(i, sched, cmd),
			LineNo:   i,
			Schedule: sched,
			Command:  cmd,
			Comment:  comment,
			Enabled:  enabled,
			System:   isSystemCronCommand(cmd),
		})
	}
	return lines, jobs
}

func renderCrontab(lines []string) []byte {
	if len(lines) == 0 {
		return []byte("")
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

type gatewayCronRoutes struct{ deps gatewayRoutesDeps }

func (h gatewayCronRoutes) handleCrontabGet(w http.ResponseWriter, _ *http.Request) {
	ops := h.deps.GatewayOps()
	ops.cronMu.Lock()
	raw, err := os.ReadFile(crontabFilePath)
	ops.cronMu.Unlock()
	if err != nil && !os.IsNotExist(err) {
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "failed to read scheduled tasks")
		return
	}
	_, jobs := parseCrontab(raw)
	writeJSON(w, map[string]any{"jobs": jobs})
}

func (h gatewayCronRoutes) handleCrontabPost(w http.ResponseWriter, r *http.Request) {
	var req cronWriteReq
	if err := decodeJSONBody(w, r, &req, 8192); err != nil {
		writeDecodeJSONError(w, err, "invalid request parameter format")
		return
	}
	auditTarget, ok := h.confirmCronWrite(w, r, req)
	if !ok {
		return
	}

	ops := h.deps.GatewayOps()
	ops.cronMu.Lock()
	defer ops.cronMu.Unlock()

	raw, err := os.ReadFile(crontabFilePath)
	if err != nil && !os.IsNotExist(err) {
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "failed to read scheduled tasks")
		return
	}
	lines, jobs := parseCrontab(raw)
	nextLines, status, errMsg := applyCronMutation(req, lines, jobs)
	if errMsg != "" {
		writeAPIError(w, status, apiErrorCodeForStatus(status), errMsg)
		return
	}

	nextRaw := renderCrontab(nextLines)
	if err := sysx.Replace(crontabFilePath, nextRaw, 0o600, true); err != nil {
		writeAPIError(w, http.StatusInternalServerError, httpx.CodeInternalError, "failed to save the scheduled task")
		return
	}
	if installedRouter {
		if err := cmdRunTimeout(5*time.Second, "/etc/init.d/cron", "reload"); err != nil {
			if rerr := cmdRunTimeout(8*time.Second, "/etc/init.d/cron", "restart"); rerr != nil {
				h.deps.RecordAudit("operation", "warn", "the scheduled task was written but the cron reload failed", map[string]string{
					"action": req.Action, "target": auditTarget, "client": requestClientIP(r),
				})
				writeAPIError(w, http.StatusInternalServerError, httpx.CodeInternalError, "the scheduled task was written to file, but the cron service reload failed, please check the service status")
				return
			}
		}
	}

	auditFields := map[string]string{
		"action": req.Action, "target": auditTarget, "client": requestClientIP(r),
	}
	if req.Action == "create" {
		auditFields["command"] = strings.TrimSpace(req.Command)
	}
	h.deps.RecordAudit("operation", "notice", "update scheduled tasks", auditFields)
	_, nextJobs := parseCrontab(nextRaw)
	writeJSON(w, map[string]any{"ok": true, "jobs": nextJobs})
}

func (h gatewayCronRoutes) confirmCronWrite(w http.ResponseWriter, r *http.Request, req cronWriteReq) (string, bool) {
	if req.Action == "create" {
		sched := strings.TrimSpace(req.Schedule)
		cmd := strings.TrimSpace(req.Command)
		if sched == "" || cmd == "" {
			writeAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, "missing schedule expression or command")
			return "", false
		}
		confirmTarget := cronCreateTarget(sched, cmd)
		if !h.deps.Confirmed(r, "cron.write", confirmTarget) {
			writeJSONStatus(w, http.StatusPreconditionRequired, map[string]any{
				"ok":            false,
				"code":          httpx.CodeConfirmRequired,
				"error":         "re-confirmation required",
				"confirmOp":     "cron.write",
				"confirmTarget": confirmTarget,
				"schedule":      sched,
				"command":       cmd,
			})
			return "", false
		}
		return sched, true
	}
	confirmTarget := req.Action + ":" + req.ID
	if !h.deps.Confirmed(r, "cron.write", confirmTarget) {
		writeAPIError(w, http.StatusPreconditionRequired, httpx.CodeConfirmRequired, "re-confirmation required")
		return "", false
	}
	return req.ID, true
}

func applyCronMutation(req cronWriteReq, lines []string, jobs []cronJob) ([]string, int, string) {
	switch req.Action {
	case "create":
		sched, err := validateCronSchedule(req.Schedule)
		if err != nil {
			return nil, http.StatusBadRequest, err.Error()
		}
		cmd := strings.TrimSpace(req.Command)
		if cmd == "" || len(cmd) > 256 || strings.ContainsAny(cmd, "\r\n\x00") {
			return nil, http.StatusBadRequest, "the command cannot be empty, contain newlines, or exceed 256 characters"
		}
		if strings.Contains(cmd, " #") {
			return nil, http.StatusBadRequest, "do not include comment markers in the command, use the note field"
		}
		comment := strings.TrimSpace(strings.ReplaceAll(req.Comment, "\n", " "))
		if len(comment) > 64 || strings.ContainsAny(comment, "\r\n\x00") {
			return nil, http.StatusBadRequest, "the note must not exceed 64 characters"
		}
		line := sched + " " + cmd
		if comment != "" {
			line += " #" + comment
		}
		return append(lines, line), http.StatusOK, ""

	case "toggle", "delete":
		idx := -1
		for i, j := range jobs {
			if j.ID == req.ID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, http.StatusNotFound, "the scheduled task does not exist or has changed, please refresh and retry"
		}
		job := jobs[idx]
		if job.System {
			return nil, http.StatusForbidden, "system protection tasks cannot be modified or deleted"
		}
		if req.Action == "delete" {
			return append(lines[:job.LineNo], lines[job.LineNo+1:]...), http.StatusOK, ""
		}
		curLine := strings.TrimSpace(lines[job.LineNo])
		if job.Enabled {
			lines[job.LineNo] = disabledPref + curLine
		} else {
			lines[job.LineNo] = strings.TrimSpace(strings.TrimPrefix(curLine, disabledPref))
		}
		return lines, http.StatusOK, ""

	default:
		return nil, http.StatusBadRequest, "invalid operation type"
	}
}
