package main

import (
	"bytes"
	"errors"
	"fmt"
	"homelab-agent/internal/config"
	hw "homelab-agent/internal/hardware"
	"homelab-agent/internal/httpx"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// =============================================================================
// 3. SATA HDD Spin-Down Policy (/api/v1/system/hd-idle) — ZERO DISK WAKE
// =============================================================================

type hdIdleConfig struct {
	Available   bool   `json:"available"`
	Enabled     bool   `json:"enabled"`
	Disk        string `json:"disk"`
	IdleMinutes int    `json:"idleMinutes"`
	Running     bool   `json:"running"`
}

// defaultIdleDisk is the site's data disk; hd-idle itself defaults to sda.
func defaultIdleDisk() string {
	_, secondary := hw.TrackedBlockDevices(activeSite())
	return defaultString(secondary, "sda")
}

func parseHDIdleUCI(secs []inventorySection) hdIdleConfig {
	cfg := hdIdleConfig{Available: true, Disk: defaultIdleDisk(), IdleMinutes: 10}
	for _, s := range secs {
		if s.kind != "hd-idle" {
			continue
		}
		o := s.options
		if d := strings.TrimSpace(o["disk"]); d != "" {
			cfg.Disk = d
		}
		cfg.Enabled = o["enabled"] == "1"
		interval, err := strconv.Atoi(strings.TrimSpace(o["idle_time_interval"]))
		if err == nil && interval > 0 {
			switch strings.ToLower(strings.TrimSpace(o["idle_time_unit"])) {
			case "hours":
				interval *= 60
			case "seconds":
				interval = max(1, (interval+59)/60)
			}
			cfg.IdleMinutes = interval
		}
		break
	}
	return cfg
}

func isHDIdleRunning() bool {
	out, err := cmdOutputTimeout(2*time.Second, "pidof", "hd-idle")
	return err == nil && len(bytes.TrimSpace(out)) > 0
}

type gatewayStorageRoutes struct{ deps gatewayRoutesDeps }

func (h gatewayStorageRoutes) handleHDIdleGet(w http.ResponseWriter, r *http.Request) {
	secs, err := h.deps.InventoryUCI(r.Context(), "hd-idle")
	if err != nil {
		writeJSON(w, hdIdleConfig{Available: false, Disk: defaultIdleDisk(), IdleMinutes: 10})
		return
	}
	cfg := parseHDIdleUCI(secs)
	cfg.Running = isHDIdleRunning()
	writeJSON(w, cfg)
}

func (h gatewayStorageRoutes) handleHDIdlePost(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled     bool `json:"enabled"`
		IdleMinutes int  `json:"idleMinutes"`
	}
	if err := decodeJSONBody(w, r, &req, 2048); err != nil {
		writeDecodeJSONError(w, err, "invalid request parameter format")
		return
	}
	if req.IdleMinutes < 1 || req.IdleMinutes > 240 {
		writeAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, "the idle hibernation time must be 1 to 240 minutes")
		return
	}
	if !installedRouter {
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "runs on the gateway only")
		return
	}

	uciMu := h.deps.UCIMu()
	uciMu.Lock()
	defer uciMu.Unlock()

	if !cleanUCI("hd-idle") {
		writeAPIError(w, http.StatusConflict, httpx.CodeConflict, "there is uncommitted hd-idle configuration")
		return
	}
	curSecs, err := h.deps.InventoryUCI(r.Context(), "hd-idle")
	if err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "failed to read the hd-idle configuration")
		return
	}
	curCfg := parseHDIdleUCI(curSecs)
	targetDisk := curCfg.Disk
	secID := "@hd-idle[0]"
	for _, s := range curSecs {
		if s.kind == "hd-idle" && uciSecIDRe.MatchString(s.id) {
			secID = s.id
			break
		}
	}

	enabledVal := "0"
	if req.Enabled {
		enabledVal = "1"
	}
	cmds := [][]string{
		{"uci", "set", "hd-idle." + secID + ".disk=" + targetDisk},
		{"uci", "set", "hd-idle." + secID + ".enabled=" + enabledVal},
		{"uci", "set", "hd-idle." + secID + ".idle_time_unit=minutes"},
		{"uci", "set", "hd-idle." + secID + ".idle_time_interval=" + strconv.Itoa(req.IdleMinutes)},
		{"uci", "commit", "hd-idle"},
	}
	for _, c := range cmds {
		if err := cmdRunTimeout(3*time.Second, c[0], c[1:]...); err != nil {
			_ = cmdRunTimeout(2*time.Second, "uci", "revert", "hd-idle")
			writeAPIError(w, http.StatusInternalServerError, httpx.CodeInternalError, "failed to save the disk hibernation policy")
			return
		}
	}
	if errMsg := applyHDIdleService(req.Enabled); errMsg != "" {
		writeAPIError(w, http.StatusInternalServerError, httpx.CodeInternalError, errMsg)
		return
	}

	h.deps.RecordAudit("operation", "notice", "update HDD hibernation policy", map[string]string{
		"action": "hd-idle", "enabled": enabledVal, "idleMinutes": strconv.Itoa(req.IdleMinutes), "client": requestClientIP(r),
	})
	secs, _ := h.deps.InventoryUCI(r.Context(), "hd-idle")
	cfg := parseHDIdleUCI(secs)
	cfg.Running = isHDIdleRunning()
	writeJSON(w, map[string]any{"ok": true, "config": cfg})
}

func applyHDIdleService(enabled bool) string {
	if enabled {
		if err := cmdRunTimeout(5*time.Second, "/etc/init.d/hd-idle", "enable"); err != nil {
			return "hibernate configuration saved, but failed to enable boot autostart"
		}
		if err := cmdRunTimeout(8*time.Second, "/etc/init.d/hd-idle", "restart"); err != nil {
			return "hibernate configuration saved, but failed to start the hd-idle service"
		}
		return ""
	}
	if err := cmdRunTimeout(5*time.Second, "/etc/init.d/hd-idle", "stop"); err != nil {
		return "hibernate configuration saved, but failed to stop the hd-idle service"
	}
	if err := cmdRunTimeout(5*time.Second, "/etc/init.d/hd-idle", "disable"); err != nil {
		return "hibernate configuration saved, but failed to disable boot autostart"
	}
	return ""
}

// =============================================================================
// 4. Samba Share Management (/api/v1/system/samba-shares)
// =============================================================================

type sambaShareItem struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Path       string `json:"path"`
	Users      string `json:"users"`
	ReadOnly   bool   `json:"readOnly"`
	GuestOk    bool   `json:"guestOk"`
	Browseable bool   `json:"browseable"`
}

type sambaShareReq struct {
	Action     string `json:"action"` // create, update, delete
	ID         string `json:"id"`
	Name       string `json:"name"`
	Path       string `json:"path"`
	Users      string `json:"users"`
	ReadOnly   bool   `json:"readOnly"`
	GuestOk    bool   `json:"guestOk"`
	Browseable *bool  `json:"browseable"`
}

func extractSambaShares(secs []inventorySection) []sambaShareItem {
	out := make([]sambaShareItem, 0)
	for _, s := range secs {
		if s.kind != "sambashare" {
			continue
		}
		o := s.options
		out = append(out, sambaShareItem{
			ID:         s.id,
			Name:       strings.TrimSpace(o["name"]),
			Path:       strings.TrimSpace(o["path"]),
			Users:      strings.TrimSpace(o["users"]),
			ReadOnly:   strings.EqualFold(o["read_only"], "yes") || o["read_only"] == "1",
			GuestOk:    strings.EqualFold(o["guest_ok"], "yes") || o["guest_ok"] == "1",
			Browseable: !(strings.EqualFold(o["browseable"], "no") || o["browseable"] == "0"),
		})
	}
	return out
}

func sambaAllowedVolumes(site *config.SiteConfig) (primary string, secondaries []string) {
	if site == nil {
		return "", nil
	}
	seen := make(map[string]bool)
	cleanMount := func(raw string) string {
		p := strings.TrimSpace(raw)
		if p == "" || !strings.HasPrefix(p, "/") {
			return ""
		}
		c := filepath.Clean(p)
		if c == "/" {
			return ""
		}
		return c
	}
	if p := cleanMount(site.PrimaryStorageMount()); p != "" {
		primary = p
		seen[p] = true
	}
	if s := cleanMount(site.SecondaryStorageMount()); s != "" && !seen[s] {
		secondaries = append(secondaries, s)
		seen[s] = true
	}
	for _, r := range site.DriveRoots {
		p := cleanMount(r.Path)
		if p == "" || seen[p] {
			continue
		}
		if primary == "" && strings.EqualFold(strings.TrimSpace(r.Key), "nvme") {
			primary = p
		} else {
			secondaries = append(secondaries, p)
		}
		seen[p] = true
	}
	return primary, secondaries
}

// validateSambaPath restricts shares strictly to data volumes configured in site.json:
// subdirectories under the primary mount (excluding app/infra dirs) or secondary data mounts.
func validateSambaPath(raw string, checkSymlinks bool) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || !strings.HasPrefix(s, "/") || strings.ContainsAny(s, "\x00\r\n'\"`") {
		return "", errors.New("invalid share path format")
	}
	// Reject raw traversal before Clean normalizes it away.
	for _, seg := range strings.Split(s, "/") {
		if seg == ".." {
			return "", errors.New("the share path must not contain parent-directory traversal")
		}
	}
	clean := filepath.Clean(s)
	site := activeSite()
	primary, secondaries := sambaAllowedVolumes(site)
	if primary == "" && len(secondaries) == 0 {
		return "", errors.New("no usable storage volume configured, please configure storageMounts or driveRoots in site.json")
	}
	allowedPrimary := primary != "" && strings.HasPrefix(clean, primary+"/")
	allowedSecondary := false
	for _, sec := range secondaries {
		if clean == sec || strings.HasPrefix(clean, sec+"/") {
			allowedSecondary = true
			break
		}
	}
	if !allowedPrimary && !allowedSecondary {
		return "", errors.New("the share path is limited to subdirectories of the configured primary storage volume or data volumes")
	}
	var blockedPrefixes []string
	if primary != "" {
		blockedPrefixes = []string{
			filepath.Join(primary, "apps"),
			filepath.Join(primary, "caddy"),
			filepath.Join(primary, "docker"),
			filepath.Join(primary, "homelab"),
		}
	}
	if rd := strings.TrimSpace(site.RouterDataDirPath()); rd != "" {
		if crd := filepath.Clean(rd); crd != "/" {
			blockedPrefixes = append(blockedPrefixes, crd)
		}
	}
	for _, bp := range blockedPrefixes {
		if clean == bp || strings.HasPrefix(clean, bp+"/") {
			return "", errors.New("this path belongs to a system service directory, it cannot be used as a share directory")
		}
	}
	// Only resolve symlinks on the primary NVMe volume (never stat secondary/SATA to avoid waking the disk).
	if checkSymlinks && allowedPrimary {
		if resolved, err := filepath.EvalSymlinks(clean); err == nil {
			if !strings.HasPrefix(resolved, primary+"/") {
				return "", errors.New("the share path symlink escapes the allowed root")
			}
			for _, bp := range blockedPrefixes {
				if resolved == bp || strings.HasPrefix(resolved, bp+"/") {
					return "", errors.New("the share path points to a protected system service directory")
				}
			}
		}
	}
	return clean, nil
}

func validateSambaUsers(raw string) (string, error) {
	fields := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
	if len(fields) == 0 {
		return "", nil
	}
	if len(fields) > 8 {
		return "", errors.New("a single share can specify at most 8 users")
	}
	cleaned := make([]string, 0, len(fields))
	for _, f := range fields {
		if !sambaUserRe.MatchString(f) {
			return "", fmt.Errorf("invalid username format %q", f)
		}
		if !slices.Contains(cleaned, f) {
			cleaned = append(cleaned, f)
		}
	}
	return strings.Join(cleaned, " "), nil
}

func findSambaShare(existing []sambaShareItem, id string) (sambaShareItem, bool) {
	for _, sh := range existing {
		if sh.ID == id {
			return sh, true
		}
	}
	return sambaShareItem{}, false
}

func (h gatewayStorageRoutes) handleSambaSharesGet(w http.ResponseWriter, r *http.Request) {
	secs, err := h.deps.InventoryUCI(r.Context(), "samba4")
	if err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "failed to read the Samba configuration")
		return
	}
	writeJSON(w, map[string]any{"shares": extractSambaShares(secs)})
}

func (h gatewayStorageRoutes) handleSambaSharesPost(w http.ResponseWriter, r *http.Request) {
	var req sambaShareReq
	if err := decodeJSONBody(w, r, &req, 8192); err != nil {
		writeDecodeJSONError(w, err, "invalid request parameter format")
		return
	}

	targetKey := req.ID
	if req.Action == "create" {
		targetKey = strings.TrimSpace(req.Name)
	}
	if !h.deps.Confirmed(r, "samba.write", req.Action+":"+targetKey) {
		writeAPIError(w, http.StatusPreconditionRequired, httpx.CodeConfirmRequired, "re-confirmation required")
		return
	}
	if !installedRouter {
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "runs on the gateway only")
		return
	}

	uciMu := h.deps.UCIMu()
	uciMu.Lock()
	defer uciMu.Unlock()

	if !cleanUCI("samba4") {
		writeAPIError(w, http.StatusConflict, httpx.CodeConflict, "there is uncommitted Samba configuration")
		return
	}
	secs, err := h.deps.InventoryUCI(r.Context(), "samba4")
	if err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "failed to read the Samba configuration")
		return
	}
	existing := extractSambaShares(secs)

	var (
		cmds   [][]string
		status int
		errMsg string
	)
	switch req.Action {
	case "create", "update":
		cmds, status, errMsg = buildSambaUpsertCmds(req, existing)
	case "delete":
		cmds, status, errMsg = buildSambaDeleteCmds(req, existing)
	default:
		status, errMsg = http.StatusBadRequest, "invalid operation type"
	}
	if errMsg != "" {
		writeAPIError(w, status, apiErrorCodeForStatus(status), errMsg)
		return
	}

	cmds = append(cmds, []string{"uci", "commit", "samba4"})
	for _, c := range cmds {
		if err := cmdRunTimeout(3*time.Second, c[0], c[1:]...); err != nil {
			// uci -q delete returns 1 when option didn't exist; ignore only that case.
			if len(c) >= 3 && c[1] == "-q" && c[2] == "delete" {
				continue
			}
			_ = cmdRunTimeout(2*time.Second, "uci", "revert", "samba4")
			writeAPIError(w, http.StatusInternalServerError, httpx.CodeInternalError, "failed to save the Samba configuration")
			return
		}
	}
	if err := cmdRunTimeout(8*time.Second, "/etc/init.d/samba4", "reload"); err != nil {
		if rerr := cmdRunTimeout(10*time.Second, "/etc/init.d/samba4", "restart"); rerr != nil {
			h.deps.RecordAudit("operation", "warn", "Samba configuration saved but the service reload failed", map[string]string{
				"action": req.Action, "target": targetKey, "client": requestClientIP(r),
			})
			writeAPIError(w, http.StatusInternalServerError, httpx.CodeInternalError, "Samba configuration saved, but the service reload failed, please check the service status")
			return
		}
	}

	h.deps.RecordAudit("operation", "notice", "update Samba LAN shares", map[string]string{
		"action": req.Action, "target": targetKey, "client": requestClientIP(r),
	})
	nextSecs, _ := h.deps.InventoryUCI(r.Context(), "samba4")
	writeJSON(w, map[string]any{"ok": true, "shares": extractSambaShares(nextSecs)})
}

func buildSambaUpsertCmds(req sambaShareReq, existing []sambaShareItem) ([][]string, int, string) {
	name := strings.TrimSpace(req.Name)
	if !sambaNameRe.MatchString(name) {
		return nil, http.StatusBadRequest, "the share name supports only letters, digits, dots, underscores and hyphens (1 to 32 characters)"
	}
	cleanPath, err := validateSambaPath(req.Path, true)
	if err != nil {
		return nil, http.StatusBadRequest, err.Error()
	}
	users, err := validateSambaUsers(req.Users)
	if err != nil {
		return nil, http.StatusBadRequest, err.Error()
	}
	if !req.GuestOk && users == "" {
		return nil, http.StatusBadRequest, "a non-guest share must specify the allowed usernames"
	}

	secID := ""
	if req.Action == "update" {
		if !uciSecIDRe.MatchString(req.ID) {
			return nil, http.StatusBadRequest, "invalid share identifier"
		}
		if _, ok := findSambaShare(existing, req.ID); !ok {
			return nil, http.StatusNotFound, "the share directory does not exist"
		}
		secID = req.ID
	} else {
		for range 8 {
			cand := "hl_smb_" + randomHex(4)
			if _, ok := findSambaShare(existing, cand); !ok {
				secID = cand
				break
			}
		}
		if secID == "" {
			return nil, http.StatusInternalServerError, "cannot allocate a share identifier"
		}
	}
	for _, other := range existing {
		if other.ID != secID && strings.EqualFold(other.Name, name) {
			return nil, http.StatusConflict, "a share directory with the same name already exists"
		}
	}

	ro, guest, browse := "no", "no", "yes"
	if req.ReadOnly {
		ro = "yes"
	}
	if req.GuestOk {
		guest = "yes"
	}
	if req.Browseable != nil && !*req.Browseable {
		browse = "no"
	}

	var cmds [][]string
	if req.Action == "create" {
		cmds = append(cmds, []string{"uci", "set", "samba4." + secID + "=sambashare"})
	}
	cmds = append(cmds,
		[]string{"uci", "set", "samba4." + secID + ".name=" + name},
		[]string{"uci", "set", "samba4." + secID + ".path=" + cleanPath},
		[]string{"uci", "set", "samba4." + secID + ".read_only=" + ro},
		[]string{"uci", "set", "samba4." + secID + ".guest_ok=" + guest},
		[]string{"uci", "set", "samba4." + secID + ".browseable=" + browse},
		[]string{"uci", "set", "samba4." + secID + ".create_mask=0666"},
		[]string{"uci", "set", "samba4." + secID + ".dir_mask=0777"},
	)
	if users != "" {
		cmds = append(cmds, []string{"uci", "set", "samba4." + secID + ".users=" + users})
	} else {
		cmds = append(cmds, []string{"uci", "-q", "delete", "samba4." + secID + ".users"})
	}
	return cmds, http.StatusOK, ""
}

func buildSambaDeleteCmds(req sambaShareReq, existing []sambaShareItem) ([][]string, int, string) {
	if !uciSecIDRe.MatchString(req.ID) {
		return nil, http.StatusBadRequest, "invalid share identifier"
	}
	if _, ok := findSambaShare(existing, req.ID); !ok {
		return nil, http.StatusNotFound, "the share directory does not exist"
	}
	return [][]string{{"uci", "delete", "samba4." + req.ID}}, http.StatusOK, ""
}
