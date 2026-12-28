package registry

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"homelab-agent/internal/auth"
	"homelab-agent/internal/sysx"
)

const (
	HostKindDevice     = "device"
	HostKindGateway    = "gateway"
	HostKindUnassigned = "unassigned"

	SourceManual = "manual"
	SourceAgent  = "agent"

	OutcomeCreated   = "created"
	OutcomeUpdated   = "updated"
	OutcomeUnchanged = "unchanged"

	MaxServicesTotal   = 256
	MaxServicesPerHost = 32
	MaxFileBytes       = 2 << 20
	MaxNameLen         = 64
	MaxPathLen         = 128
	MaxNoteLen         = 160
	MaxExternalKeyLen  = 64
)

var (
	ErrStoreCorrupt       = errors.New("the host service configuration is corrupted, modification refused")
	ErrNotFound           = errors.New("service record not found")
	ErrLimitReached       = errors.New("the host service count reached the limit")
	ErrHostLimitReached   = errors.New("the host service count reached the limit")
	ErrInvalidName        = errors.New("the service name must be 1 to 64 characters")
	ErrInvalidPort        = errors.New("the port must be an integer between 1 and 65535")
	ErrInvalidProto       = errors.New("the protocol supports only http, https, tcp, udp, ssh or smb")
	ErrInvalidPath        = errors.New("invalid path format, must start with /")
	ErrInvalidNote        = errors.New("the note cannot exceed 160 characters")
	ErrInvalidExternalKey = errors.New("the external identifier supports only letters, digits and . _ : / -")
	ErrInvalidHost        = errors.New("invalid host identifier")
	ErrInvalidIP          = errors.New("the address must be a valid LAN address")
	ErrHostConflict       = errors.New("multiple devices conflict at this address, please specify an explicit MAC and retry")
	ErrHostForbidden      = errors.New("the current token has no permission for this host")
	ErrOwnershipConflict  = errors.New("this service is maintained by the administrator or another token, the current token cannot overwrite it")
	ErrHostIdentityLocked = errors.New("the API token cannot change the host ownership of an existing service")
	ErrRevisionConflict   = errors.New("the service record was updated, please refresh and retry")
	ErrServiceDuplicate   = errors.New("a service with the same port and path already exists on the host")
	ErrAdminOnly          = errors.New("this operation is admin-only")

	externalKeyRe = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,64}$`)
	validProtos   = map[string]bool{
		"http": true, "https": true, "tcp": true, "udp": true, "ssh": true, "smb": true,
	}
)

type HostRef struct {
	Kind string `json:"kind"`
	MAC  string `json:"mac,omitempty"`
}

func (h HostRef) Key() string {
	switch h.Kind {
	case HostKindGateway:
		return HostKindGateway
	case HostKindDevice:
		return HostKindDevice + ":" + h.MAC
	default:
		return HostKindUnassigned
	}
}

type RegisteredService struct {
	ID           string  `json:"id"`
	ExternalKey  string  `json:"externalKey,omitempty"`
	Host         HostRef `json:"host"`
	IP           string  `json:"ip"`
	Port         int     `json:"port"`
	Proto        string  `json:"proto"`
	Name         string  `json:"name"`
	Path         string  `json:"path,omitempty"`
	Note         string  `json:"note,omitempty"`
	Source       string  `json:"source"`
	UpdatedBy    string  `json:"updatedBy"`
	OwnerTokenID string  `json:"ownerTokenId,omitempty"`
	Revision     int64   `json:"revision"`
	CreatedAt    int64   `json:"createdAt"`
	UpdatedAt    int64   `json:"updatedAt"`
}

type ResolvedService struct {
	RegisteredService
	ResolvedIP         string `json:"resolvedIp,omitempty"`
	HostName           string `json:"hostName,omitempty"`
	IPDrifted          bool   `json:"ipDrifted,omitempty"`
	OpenURL            string `json:"openUrl,omitempty"`
	DuplicateCandidate bool   `json:"duplicateCandidate,omitempty"`
}

type UpsertInput struct {
	ID               string `json:"id,omitempty"`
	ExternalKey      string `json:"externalKey,omitempty"`
	HostKind         string `json:"hostKind,omitempty"`
	MAC              string `json:"mac,omitempty"`
	IP               string `json:"ip,omitempty"`
	Port             int    `json:"port"`
	Proto            string `json:"proto"`
	Name             string `json:"name"`
	Path             string `json:"path,omitempty"`
	Note             string `json:"note,omitempty"`
	ExpectedRevision int64  `json:"expectedRevision,omitempty"`
}

type ListFilter struct {
	HostKind string
	MAC      string
	IP       string
	Query    string
}

type Actor struct {
	IsAdmin      bool
	TokenID      string
	Label        string
	AllowedHosts []string
}

type HostContext struct {
	GatewayIP       string
	GatewayName     string
	IsLANHostIP     func(ip net.IP) bool
	LookupMACByIP   func(ip string) (mac string, conflict bool)
	LookupIPByMAC   func(mac string) string
	LookupNameByMAC func(mac string) string
}

type storeFile struct {
	Services []RegisteredService `json:"services"`
}

type Store struct {
	mu      sync.Mutex
	path    string
	loaded  bool
	modTime time.Time
	size    int64
	corrupt bool
	items   []RegisteredService
}

func NewStore(dataDir string) *Store {
	s := &Store{}
	if strings.TrimSpace(dataDir) != "" {
		s.path = filepath.Join(dataDir, "host-services.json")
	}
	return s
}

func (s *Store) loadLocked() error {
	if s == nil || s.path == "" {
		return nil
	}
	fi, err := os.Stat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.loaded = true
			s.corrupt = false
			s.modTime = time.Time{}
			s.size = 0
			s.items = nil
			return nil
		}
		s.corrupt = true
		return ErrStoreCorrupt
	}
	if s.loaded && !s.corrupt && fi.ModTime().Equal(s.modTime) && fi.Size() == s.size {
		return nil
	}
	if fi.Size() > MaxFileBytes {
		s.corrupt = true
		return ErrStoreCorrupt
	}
	raw, err := os.ReadFile(s.path)
	if err != nil || int64(len(raw)) > MaxFileBytes {
		s.corrupt = true
		return ErrStoreCorrupt
	}
	var f storeFile
	if err := json.Unmarshal(raw, &f); err != nil {
		s.corrupt = true
		return ErrStoreCorrupt
	}
	if len(f.Services) > MaxServicesTotal {
		s.corrupt = true
		return ErrStoreCorrupt
	}
	seen := make(map[string]bool, len(f.Services))
	for _, svc := range f.Services {
		if svc.ID == "" || seen[svc.ID] || svc.Port < 1 || svc.Port > 65535 || !validProtos[svc.Proto] {
			s.corrupt = true
			return ErrStoreCorrupt
		}
		seen[svc.ID] = true
	}
	s.loaded = true
	s.corrupt = false
	s.modTime = fi.ModTime()
	s.size = fi.Size()
	s.items = f.Services
	return nil
}

func (s *Store) saveLocked(items []RegisteredService) error {
	if s == nil || s.path == "" {
		s.items = items
		return nil
	}
	out, err := json.MarshalIndent(storeFile{Services: items}, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	if int64(len(out)) > MaxFileBytes {
		return ErrLimitReached
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	if err := sysx.Replace(s.path, out, 0o600, true); err != nil {
		return err
	}
	if fi, statErr := os.Stat(s.path); statErr == nil {
		s.modTime = fi.ModTime()
		s.size = fi.Size()
	}
	s.loaded = true
	s.corrupt = false
	s.items = items
	return nil
}

func newServiceID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "svc_" + hex.EncodeToString(b), nil
}

func (s *Store) List(filter ListFilter, actor Actor, hc HostContext) ([]ResolvedService, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadLocked(); err != nil {
		return nil, true, err
	}
	return resolveAndFilter(s.items, filter, actor, hc), false, nil
}

func checkCapacity(items []RegisteredService) error {
	if len(items) > MaxServicesTotal {
		return ErrLimitReached
	}
	perHost := make(map[string]int, len(items))
	for _, svc := range items {
		k := svc.Host.Key()
		if svc.Host.Kind == HostKindUnassigned {
			k += ":" + svc.IP
		}
		perHost[k]++
		if perHost[k] > MaxServicesPerHost {
			return ErrHostLimitReached
		}
	}
	return nil
}

func (s *Store) Upsert(in UpsertInput, actor Actor, hc HostContext, now time.Time) (ResolvedService, string, error) {
	clean, err := validateAndResolveInput(in, actor, hc)
	if err != nil {
		return ResolvedService{}, "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadLocked(); err != nil {
		return ResolvedService{}, "", err
	}
	idx, err := findUpsertTarget(s.items, clean, in.ExpectedRevision, actor)
	if err != nil {
		return ResolvedService{}, "", err
	}
	next := append([]RegisteredService(nil), s.items...)
	var saved RegisteredService
	outcome := OutcomeCreated
	if idx >= 0 {
		existing := next[idx]
		if serviceContentEqual(existing, clean) {
			return resolveOne(existing, next, hc), OutcomeUnchanged, nil
		}
		saved = existing
		saved.Host = clean.Host
		saved.IP = clean.IP
		saved.Port = clean.Port
		saved.Proto = clean.Proto
		saved.Name = clean.Name
		saved.Path = clean.Path
		saved.Note = clean.Note
		if clean.ExternalKey != "" {
			saved.ExternalKey = clean.ExternalKey
		}
		saved.UpdatedAt = now.Unix()
		saved.UpdatedBy = actorUpdatedBy(actor)
		saved.Revision++
		next[idx] = saved
		outcome = OutcomeUpdated
	} else {
		id, err := newServiceID()
		if err != nil {
			return ResolvedService{}, "", err
		}
		src := SourceManual
		ownerID := ""
		if !actor.IsAdmin {
			src = SourceAgent
			ownerID = actor.TokenID
		}
		ts := now.Unix()
		saved = RegisteredService{
			ID:           id,
			ExternalKey:  clean.ExternalKey,
			Host:         clean.Host,
			IP:           clean.IP,
			Port:         clean.Port,
			Proto:        clean.Proto,
			Name:         clean.Name,
			Path:         clean.Path,
			Note:         clean.Note,
			Source:       src,
			UpdatedBy:    actorUpdatedBy(actor),
			OwnerTokenID: ownerID,
			Revision:     1,
			CreatedAt:    ts,
			UpdatedAt:    ts,
		}
		next = append(next, saved)
	}
	if err := checkCapacity(next); err != nil {
		return ResolvedService{}, "", err
	}
	sortServices(next)
	if err := s.saveLocked(next); err != nil {
		return ResolvedService{}, "", err
	}
	return resolveOne(saved, next, hc), outcome, nil
}

func (s *Store) Bind(id, hostKind, mac string, expectedRevision int64, actor Actor, hc HostContext, now time.Time) (ResolvedService, error) {
	if !actor.IsAdmin {
		return ResolvedService{}, ErrAdminOnly
	}
	var target HostRef
	switch strings.ToLower(strings.TrimSpace(hostKind)) {
	case HostKindGateway:
		target = HostRef{Kind: HostKindGateway}
	case HostKindDevice:
		norm := auth.NormalizeMAC(mac)
		if norm == "" {
			return ResolvedService{}, ErrInvalidHost
		}
		target = HostRef{Kind: HostKindDevice, MAC: norm}
	default:
		return ResolvedService{}, ErrInvalidHost
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadLocked(); err != nil {
		return ResolvedService{}, err
	}
	idx := slices.IndexFunc(s.items, func(svc RegisteredService) bool { return svc.ID == strings.TrimSpace(id) })
	if idx < 0 {
		return ResolvedService{}, ErrNotFound
	}
	existing := s.items[idx]
	if expectedRevision > 0 && existing.Revision != expectedRevision {
		return ResolvedService{}, ErrRevisionConflict
	}
	next := append([]RegisteredService(nil), s.items...)
	existing.Host = target
	if target.Kind == HostKindGateway && hc.GatewayIP != "" {
		existing.IP = hc.GatewayIP
	} else if target.Kind == HostKindDevice && hc.LookupIPByMAC != nil {
		if ip := strings.TrimSpace(hc.LookupIPByMAC(target.MAC)); ip != "" {
			existing.IP = ip
		}
	}
	existing.UpdatedBy = actorUpdatedBy(actor)
	existing.UpdatedAt = now.Unix()
	existing.Revision++
	next[idx] = existing
	if err := checkCapacity(next); err != nil {
		return ResolvedService{}, err
	}
	sortServices(next)
	if err := s.saveLocked(next); err != nil {
		return ResolvedService{}, err
	}
	return resolveOne(existing, next, hc), nil
}

func (s *Store) Delete(id string, expectedRevision int64, actor Actor) (RegisteredService, error) {
	if !actor.IsAdmin {
		return RegisteredService{}, ErrAdminOnly
	}
	targetID := strings.TrimSpace(id)
	if targetID == "" {
		return RegisteredService{}, ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadLocked(); err != nil {
		return RegisteredService{}, err
	}
	idx := slices.IndexFunc(s.items, func(svc RegisteredService) bool { return svc.ID == targetID })
	if idx < 0 {
		return RegisteredService{}, ErrNotFound
	}
	removed := s.items[idx]
	if expectedRevision > 0 && removed.Revision != expectedRevision {
		return RegisteredService{}, ErrRevisionConflict
	}
	next := make([]RegisteredService, 0, len(s.items)-1)
	next = append(next, s.items[:idx]...)
	next = append(next, s.items[idx+1:]...)
	if err := s.saveLocked(next); err != nil {
		return RegisteredService{}, err
	}
	return removed, nil
}

func (s *Store) CountByHost() (total int, byMAC map[string]int, gatewayCount int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadLocked(); err != nil {
		return 0, nil, 0
	}
	byMAC = make(map[string]int)
	for _, svc := range s.items {
		total++
		switch svc.Host.Kind {
		case HostKindGateway:
			gatewayCount++
		case HostKindDevice:
			if svc.Host.MAC != "" {
				byMAC[svc.Host.MAC]++
			}
		}
	}
	return total, byMAC, gatewayCount
}

func sortServices(items []RegisteredService) {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Host.Key() != items[j].Host.Key() {
			return items[i].Host.Key() < items[j].Host.Key()
		}
		if items[i].Port != items[j].Port {
			return items[i].Port < items[j].Port
		}
		if items[i].Name != items[j].Name {
			return items[i].Name < items[j].Name
		}
		return items[i].ID < items[j].ID
	})
}
