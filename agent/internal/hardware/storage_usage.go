package hardware

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"homelab-agent/internal/httpx"
	"homelab-agent/internal/sysx"
)

// UsageEntry represents one child entry inside a scanned directory.
type UsageEntry struct {
	Name string `json:"name"`
	KB   int64  `json:"kb"`
	Dir  bool   `json:"dir"`
}

// UsageResult stores a single-level directory size scan result.
// Partial scans are never persisted so they cannot overwrite a complete scan.
type UsageResult struct {
	Root      string       `json:"root"`
	Path      string       `json:"path"`
	TotalKB   int64        `json:"totalKb"`
	Entries   []UsageEntry `json:"entries"`
	OtherKB   int64        `json:"otherKb,omitempty"`
	ScannedAt int64        `json:"scannedAt"`
	TookMs    int64        `json:"tookMs"`
	Partial   bool         `json:"partial,omitempty"`
}

// UsageCache persists recent directory scan results so sleeping disks stay idle.
type UsageCache struct {
	mu      sync.Mutex
	path    string
	loaded  bool
	corrupt bool
	items   map[string]UsageResult
}

const (
	usageCacheSize    = 32
	usageCacheMaxSize = 4 << 20
	// UsageOwnGrace extends a scan's wake claim briefly so the periodic probe sees it.
	UsageOwnGrace = time.Minute
)

// SetPath configures the persistence path before first load.
func (c *UsageCache) SetPath(path string) {
	c.mu.Lock()
	if !c.loaded {
		c.path = path
	}
	c.mu.Unlock()
}

// Corrupt reports whether the cache file was corrupt and writes are locked out.
func (c *UsageCache) Corrupt() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.corrupt
}

func (c *UsageCache) loadLocked() {
	if c.loaded {
		return
	}
	c.loaded, c.items = true, map[string]UsageResult{}
	if c.path == "" {
		return
	}
	b, err := os.ReadFile(c.path)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("usage-cache.json read failed (%s): %v; locking writes", c.path, err)
			c.corrupt = true
		}
		return
	}
	if len(b) >= usageCacheMaxSize {
		sysx.BackupCorruptFile(c.path, fmt.Sprintf("size %d exceeds 4 MiB limit", len(b)))
		c.corrupt = true
		return
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return
	}
	var loaded map[string]UsageResult
	if err := json.Unmarshal(b, &loaded); err != nil {
		sysx.BackupCorruptFile(c.path, fmt.Sprintf("json unmarshal: %v", err))
		c.corrupt = true
		return
	}
	if loaded != nil {
		c.items = loaded
	}
}

// GetAt configures path, fetches key, and mirrors the corrupt lockout flag into *corrupt.
func (c *UsageCache) GetAt(path, key string, corrupt *bool) (UsageResult, bool) {
	c.SetPath(path)
	res, ok := c.Get(key)
	if corrupt != nil {
		*corrupt = c.Corrupt()
	}
	return res, ok
}

// SaveAt configures path, stores res at key, and mirrors the corrupt lockout flag into *corrupt.
func (c *UsageCache) Save(path, key string, res UsageResult, corrupt *bool) error {
	c.SetPath(path)
	err := c.Put(key, res)
	if corrupt != nil {
		*corrupt = c.Corrupt()
	}
	return err
}

// Get returns a cached scan result for key.
func (c *UsageCache) Get(key string) (UsageResult, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.loadLocked()
	res, ok := c.items[key]
	return res, ok
}

// Put stores a completed scan result and persists the bounded cache to disk.
func (c *UsageCache) Put(key string, res UsageResult) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.loadLocked()
	if c.corrupt {
		return errors.New("usage-cache.json was corrupted and backed up; write refused to avoid overwriting historical records")
	}
	c.items[key] = res
	for len(c.items) > usageCacheSize {
		oldest := ""
		for k, v := range c.items {
			if oldest == "" || v.ScannedAt < c.items[oldest].ScannedAt {
				oldest = k
			}
		}
		delete(c.items, oldest)
	}
	if c.path != "" {
		b, err := json.Marshal(c.items)
		if err != nil {
			log.Printf("storage usage cache marshal failed: %v", err)
			return err
		}
		if err := sysx.Replace(c.path, b, 0o600, false); err != nil {
			log.Printf("storage usage cache persist failed (%s): %v", c.path, err)
			return err
		}
	}
	return nil
}

// CleanUsagePath validates and normalizes a relative path without touching the filesystem.
func CleanUsagePath(raw string) (string, bool) {
	if strings.ContainsRune(raw, 0) || len(raw) > 1024 {
		return "", false
	}
	for _, seg := range strings.Split(strings.ReplaceAll(raw, "\\", "/"), "/") {
		if seg == ".." {
			return "", false
		}
	}
	return filepath.Clean("/" + raw), true
}

// DuArgs builds the bounded du invocation arguments for target.
func DuArgs(target string) []string {
	return []string{"-x", "-k", "-a", "-d", "1", "--", target}
}

// ParseDu parses du -x -k -a -d 1 output for target.
// seen reports whether du printed the line for target itself: an empty
// directory is a valid total of zero, while no line at all is a failed scan.
func ParseDu(out []byte, target string) (total int64, entries []UsageEntry, seen bool) {
	prefix := strings.TrimSuffix(target, "/") + "/"
	for _, line := range strings.Split(string(out), "\n") {
		size, path, ok := strings.Cut(line, "\t")
		kb, err := strconv.ParseInt(strings.TrimSpace(size), 10, 64)
		if !ok || err != nil || kb < 0 {
			continue
		}
		if path == target || path+"/" == prefix {
			total, seen = kb, true
		} else if name, isChild := strings.CutPrefix(path, prefix); isChild && name != "" && !strings.Contains(name, "/") {
			entries = append(entries, UsageEntry{Name: name, KB: kb})
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].KB != entries[j].KB {
			return entries[i].KB > entries[j].KB
		}
		return entries[i].Name < entries[j].Name
	})
	return total, entries, seen
}

// UsageDeps injects host runtime hooks for HandleUsage.
type UsageDeps struct {
	GetCached      func(key string) (UsageResult, bool)
	PutCached      func(key string, res UsageResult) error
	ScanSlot       chan struct{}
	Run            ToolExecFunc
	Confirmed      func(r *http.Request, op, target string) bool
	ResolvePath    func(rootID, rel string) (requireMount bool, base, target string, status int, msg string)
	ErrorCode      func(status int) string
	MarkOwn        func(reason string, d time.Duration)
	EndOwn         func(reason string, success bool)
	MarkSATAActive func()
	RecordAudit    func(category, level, summary string, fields map[string]string)
}

func buildUsageResult(ctx context.Context, root, rel, target string, total int64, entries []UsageEntry, started time.Time, partial bool) (UsageResult, bool) {
	res := UsageResult{
		Root:      root,
		Path:      rel,
		TotalKB:   total,
		ScannedAt: time.Now().UnixMilli(),
		TookMs:    time.Since(started).Milliseconds(),
		Partial:   partial,
	}
	const keep = 120
	for i, e := range entries {
		if ctx.Err() != nil {
			return UsageResult{}, false
		}
		if i >= keep {
			res.OtherKB += e.KB
			continue
		}
		if fi, err := os.Lstat(filepath.Join(target, e.Name)); err == nil {
			e.Dir = fi.IsDir()
		}
		res.Entries = append(res.Entries, e)
	}
	if res.Entries == nil {
		res.Entries = []UsageEntry{}
	}
	return res, true
}

func handleUsageToolErr(w http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, ErrToolBusy):
		WriteBusy(w, "a scan is already running")
		return true
	case errors.Is(err, ErrToolUnavailable):
		log.Printf("handleUsage tool unavailable: %v", err)
		httpx.WriteAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "the diagnostic task environment is unavailable")
		return true
	case errors.Is(err, ErrToolTimeout):
		log.Printf("handleUsage timeout: %v", err)
		httpx.WriteAPIError(w, http.StatusGatewayTimeout, httpx.CodeGatewayTimeout, "execution timed out, stopped")
		return true
	case errors.Is(err, ErrToolOverflow):
		log.Printf("handleUsage overflow: %v", err)
		httpx.WriteAPIError(w, http.StatusGatewayTimeout, httpx.CodeGatewayTimeout, "output exceeded the limit, stopped")
		return true
	default:
		return false
	}
}

// HandleUsage serves cached directory usage (GET) or triggers a guarded du scan (POST).
func HandleUsage(w http.ResponseWriter, r *http.Request, deps UsageDeps) {
	var body struct {
		Root string `json:"root"`
		Path string `json:"path"`
	}
	if r.Method == http.MethodGet {
		body.Root, body.Path = r.URL.Query().Get("root"), r.URL.Query().Get("path")
	} else if r.Method != http.MethodPost {
		httpx.WriteAPIError(w, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed, "method not allowed")
		return
	} else if httpx.DecodeJSONBody(w, r, &body, 4096) != nil {
		httpx.WriteAPIError(w, http.StatusBadRequest, httpx.CodeInvalidJSON, "bad request")
		return
	}
	rel, ok := CleanUsagePath(body.Path)
	if !ok || body.Root != "nvme" && body.Root != "sata" {
		httpx.WriteAPIError(w, http.StatusBadRequest, httpx.CodeBadRequest, "invalid path")
		return
	}
	key := body.Root + ":" + rel
	if r.Method == http.MethodGet { // cached answers only
		if res, hit := deps.GetCached(key); hit {
			httpx.WriteJSON(w, map[string]any{"cached": true, "result": res})
		} else {
			httpx.WriteJSON(w, map[string]any{"cached": false})
		}
		return
	}
	timeout := 60 * time.Second
	if body.Root == "sata" {
		// Scanning spins the disk up. The administrator must confirm this exact path first.
		if deps.Confirmed == nil || !deps.Confirmed(r, "storage.scan", key) {
			httpx.WriteAPIError(w, http.StatusPreconditionRequired, httpx.CodePreconditionRequired, "the scan will wake the HDD, confirmation required")
			return
		}
		timeout = 180 * time.Second
	}
	if !TrySlot(deps.ScanSlot) {
		WriteBusy(w, "a scan is already running")
		return
	}
	defer func() { <-deps.ScanSlot }()
	requireMount, base, target, status, msg := deps.ResolvePath(body.Root, rel)
	if msg != "" {
		code := httpx.CodeBadRequest
		if deps.ErrorCode != nil {
			code = deps.ErrorCode(status)
		}
		httpx.WriteAPIError(w, status, code, msg)
		return
	}
	if mounts := MountedPaths(); requireMount && len(mounts) > 0 && !mounts[base] {
		httpx.WriteAPIError(w, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "the disk is not mounted")
		return
	}
	if r.Context().Err() != nil {
		return
	}
	if body.Root == "sata" {
		if deps.MarkOwn != nil {
			deps.MarkOwn("directory space scan", timeout+UsageOwnGrace)
		}
		if deps.MarkSATAActive != nil {
			deps.MarkSATAActive()
		}
		if deps.RecordAudit != nil {
			deps.RecordAudit("operation", "notice", "manually scan HDD directory space", map[string]string{"path": rel, "client": httpx.ClientIP(r)})
		}
	}
	started := time.Now()
	out, err := deps.Run(r.Context(), ToolCmd{Class: "scan", Name: "du", Args: DuArgs(target), Timeout: timeout, MaxOut: 2 << 20})
	if body.Root == "sata" && deps.EndOwn != nil {
		deps.EndOwn("directory space scan", err == nil && r.Context().Err() == nil)
	}
	if r.Context().Err() != nil {
		return
	}
	if handleUsageToolErr(w, err) {
		return
	}
	partial := err != nil
	total, entries, seen := ParseDu(out, target)
	if !seen {
		errMsg := "the scan returned no result"
		if partial {
			errMsg = "scan failed"
		}
		httpx.WriteAPIError(w, http.StatusBadGateway, httpx.CodeBadGateway, errMsg)
		return
	}
	res, built := buildUsageResult(r.Context(), body.Root, rel, target, total, entries, started, partial)
	if !built {
		return
	}
	if !res.Partial && deps.PutCached != nil {
		if putErr := deps.PutCached(key, res); putErr != nil {
			log.Printf("storage usage cache put skipped: %v", putErr)
		}
	}
	httpx.WriteJSON(w, map[string]any{"cached": false, "result": res})
}
