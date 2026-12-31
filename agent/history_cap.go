package main

import (
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// defaultStorageMaxHistoryMB bounds historical data on small-flash app hosts
// when site.json does not set storageMaxHistoryMB.
const defaultStorageMaxHistoryMB = 50

// historyCapKeepFresh protects the active sampling window: files touched more
// recently than this are never removed by the cap janitor.
const historyCapKeepFresh = 2 * time.Hour

// historyCapProtected names live configuration or state, never history.
var historyCapProtected = map[string]bool{
	"site.json":              true,
	"auth.json":              true,
	"aliases.json":           true,
	"client-models.json":     true,
	"control-devices.json":   true,
	"bluetooth-aliases.json": true,
	// Live state the cap must never reclaim: the rollback hard-link source kept
	// by the deploy script, the token store, the rescue key, the proxy secret
	// env and the safeops transaction journal.
	"homelab-agent":   true,
	"api-tokens.json": true,
	"rescue.pem":      true,
	"agent.env":       true,
	"pending.json":    true,
}

// historyCapProtectedExt lists file suffixes that stay even when old: the
// SQLite databases are bounded by time retention and deleting a WAL sibling
// under a live handle would corrupt the store.
var historyCapProtectedExt = []string{".db", ".db-wal", ".db-shm", ".db-journal"}

// historyCapLoop enforces the historical data storage budget every 15 minutes.
func (a *Agent) historyCapLoop() {
	tick := time.NewTicker(15 * time.Minute)
	defer tick.Stop()
	for {
		a.enforceHistoryStorageCap()
		select {
		case <-a.life.ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (a *Agent) enforceHistoryStorageCap() {
	root := a.life.cfg.DataDir
	if root == "" {
		return
	}
	mb := a.siteConfig().StorageMaxHistoryMB
	if mb <= 0 {
		mb = defaultStorageMaxHistoryMB
	}
	capBytes := int64(mb) * 1024 * 1024
	type histFile struct {
		path string
		size int64
		mod  time.Time
	}
	var candidates []histFile
	var total int64
	now := time.Now()
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d == nil {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			// App code and deployment rollback bundles are not history. The
			// console bundle must survive, and stage retention belongs to the
			// deploy script's keep-newest policy, never to this budget (v1.1.4
			// incident: the cap ate dist/ and gutted rollback bundles).
			if name == "dist" || strings.HasPrefix(name, ".release.") {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		size := info.Size()
		total += size
		if historyCapProtected[name] || now.Sub(info.ModTime()) < historyCapKeepFresh {
			return nil
		}
		for _, ext := range historyCapProtectedExt {
			if strings.HasSuffix(name, ext) {
				return nil
			}
		}
		candidates = append(candidates, histFile{path: p, size: size, mod: info.ModTime()})
		return nil
	})
	if total <= capBytes {
		return
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].mod.Before(candidates[j].mod) })
	freed := int64(0)
	for _, f := range candidates {
		if total-freed <= capBytes {
			break
		}
		if err := os.Remove(f.path); err == nil {
			freed += f.size
			total -= f.size
		}
	}
	if freed > 0 {
		log.Printf("history storage cap: removed %.1f MB of old history (budget %d MB)", float64(freed)/(1024*1024), mb)
	}
}
