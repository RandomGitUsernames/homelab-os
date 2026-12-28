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
		if err != nil || d == nil || d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		name := d.Name()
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
