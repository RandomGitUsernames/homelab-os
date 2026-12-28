package dockerctl

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"homelab-agent/internal/model"
)

// ReadContainers lists all Docker containers and merges cached per-container resource stats.
func ReadContainers(client *http.Client, stats map[string]StatSample) []model.DockerTelemetry {
	if client == nil {
		return nil
	}
	resp, err := client.Get("http://docker/containers/json?all=1")
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	var raw []struct {
		ID     string            `json:"Id"`
		Names  []string          `json:"Names"`
		Image  string            `json:"Image"`
		State  string            `json:"State"`
		Status string            `json:"Status"`
		Labels map[string]string `json:"Labels"`
		Ports  []struct {
			PublicPort  int `json:"PublicPort"`
			PrivatePort int `json:"PrivatePort"`
		} `json:"Ports"`
		HostConfig struct {
			NetworkMode string `json:"NetworkMode"`
		} `json:"HostConfig"`
		Mounts []struct {
			Source      string `json:"Source"`
			Destination string `json:"Destination"`
			RW          bool   `json:"RW"`
		} `json:"Mounts"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil
	}

	var list []model.DockerTelemetry
	for _, c := range raw {
		shortID := c.ID
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		name := shortID
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		stack := c.Labels["com.docker.compose.project"]
		if stack == "" {
			stack = "standalone"
		}
		portSet := make(map[string]bool)
		var portList []string
		for _, p := range c.Ports {
			s := fmt.Sprintf(":%d", p.PrivatePort)
			if p.PublicPort > 0 {
				s = fmt.Sprintf(":%d", p.PublicPort)
			}
			if !portSet[s] {
				portSet[s] = true
				portList = append(portList, s)
			}
		}
		var vols []string
		for _, m := range c.Mounts {
			mode := "ro"
			if m.RW {
				mode = "rw"
			}
			vols = append(vols, fmt.Sprintf("%s:%s:%s", m.Source, m.Destination, mode))
		}
		status := "stopped"
		if c.State == "running" {
			status = "running"
		}
		st := stats[shortID]
		list = append(list, model.DockerTelemetry{
			ID:         shortID,
			Name:       name,
			Image:      c.Image,
			Stack:      stack,
			Status:     status,
			Uptime:     c.Status,
			Ports:      strings.Join(portList, " "),
			Network:    c.HostConfig.NetworkMode,
			Volumes:    vols,
			CPUPct:     st.CPUPct,
			MemMB:      st.MemMB,
			MemLimitMB: st.MemLimitMB,
		})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list
}

// StripMuxHeaders strips Docker 8-byte multiplexed log headers and splits non-empty lines.
func StripMuxHeaders(raw []byte) []string {
	var lines []string
	i := 0
	for i < len(raw) {
		if i+8 <= len(raw) && (raw[i] == 1 || raw[i] == 2) && raw[i+1] == 0 && raw[i+2] == 0 && raw[i+3] == 0 {
			sz := int(raw[i+4])<<24 | int(raw[i+5])<<16 | int(raw[i+6])<<8 | int(raw[i+7])
			i += 8
			if sz > 0 && i+sz <= len(raw) {
				chunk := strings.TrimRight(string(raw[i:i+sz]), "\r\n")
				for _, l := range strings.Split(chunk, "\n") {
					if strings.TrimSpace(l) != "" {
						lines = append(lines, l)
					}
				}
				i += sz
				continue
			}
		}
		// Fallback for TTY containers without 8-byte framing.
		rest := strings.TrimRight(string(raw[i:]), "\r\n")
		for _, l := range strings.Split(rest, "\n") {
			if strings.TrimSpace(l) != "" {
				lines = append(lines, l)
			}
		}
		break
	}
	return lines
}

type portTmpl struct {
	PublicPort  int `json:"PublicPort"`
	PrivatePort int `json:"PrivatePort"`
}

type mountTmpl struct {
	Type        string `json:"Type"`
	Name        string `json:"Name"`
	Source      string `json:"Source"`
	Destination string `json:"Destination"`
	Mode        string `json:"Mode"`
	RW          *bool  `json:"RW"`
}

// docker ps template rows differ across CLI versions: newer builds emit
// structured JSON for Names/Labels/Ports/Networks/Mounts, older gateways
// emit plain comma-joined strings. Each flex type accepts both forms so one
// parser serves every docker build without dropping the whole row.

type flexNames []string

func (f *flexNames) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*f = splitCSVField(s)
		return nil
	}
	var arr []string
	if err := json.Unmarshal(b, &arr); err != nil {
		return err
	}
	*f = arr
	return nil
}

type flexLabels map[string]string

func (l *flexLabels) UnmarshalJSON(b []byte) error {
	var m map[string]string
	if err := json.Unmarshal(b, &m); err == nil {
		*l = m
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	out := make(map[string]string)
	for _, pair := range strings.Split(s, ",") {
		if k, v, ok := strings.Cut(pair, "="); ok && strings.TrimSpace(k) != "" {
			out[strings.TrimSpace(k)] = v
		}
	}
	*l = out
	return nil
}

// flexPorts yields display fragments: ":private" or ":public" from the
// structured form, the raw fragment list from the string form.
type flexPorts []string

func (p *flexPorts) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*p = splitCSVField(s)
		return nil
	}
	var arr []portTmpl
	if err := json.Unmarshal(b, &arr); err != nil {
		return err
	}
	out := make([]string, 0, len(arr))
	for _, pt := range arr {
		frag := fmt.Sprintf(":%d", pt.PrivatePort)
		if pt.PublicPort > 0 {
			frag = fmt.Sprintf(":%d", pt.PublicPort)
		}
		out = append(out, frag)
	}
	*p = out
	return nil
}

type flexNetworks []string

func (n *flexNetworks) UnmarshalJSON(b []byte) error {
	var m map[string][]string
	if err := json.Unmarshal(b, &m); err == nil {
		for k := range m {
			*n = append(*n, k)
		}
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	*n = splitCSVField(s)
	return nil
}

type flexMounts struct {
	Structured []mountTmpl
	Raw        []string
}

func (m *flexMounts) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		m.Raw = splitCSVField(s)
		return nil
	}
	var arr []mountTmpl
	if err := json.Unmarshal(b, &arr); err != nil {
		return err
	}
	m.Structured = arr
	return nil
}

func splitCSVField(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ParseRemoteContainers builds container telemetry from `docker ps` and
// `docker stats --no-stream` JSON lines collected over SSH on a remote gateway.
func ParseRemoteContainers(psJSON, statsJSON []byte) []model.DockerTelemetry {
	type psRow struct {
		ID       string       `json:"ID"`
		Names    flexNames    `json:"Names"`
		Image    string       `json:"Image"`
		State    string       `json:"State"`
		Status   string       `json:"Status"`
		Labels   flexLabels   `json:"Labels"`
		Ports    flexPorts    `json:"Ports"`
		Networks flexNetworks `json:"Networks"`
		Mounts   flexMounts   `json:"Mounts"`
	}
	type statRow struct {
		ID       string `json:"ID"`
		Name     string `json:"Name"`
		CPUPerc  string `json:"CPUPerc"`
		MemUsage string `json:"MemUsage"`
	}
	statsByID := make(map[string]StatSample)
	for _, line := range strings.Split(string(statsJSON), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var s statRow
		if json.Unmarshal([]byte(line), &s) != nil {
			continue
		}
		sample := StatSample{}
		if f, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(s.CPUPerc), "%"), 64); err == nil {
			sample.CPUPct = f
		}
		if parts := strings.SplitN(s.MemUsage, "/", 2); len(parts) == 2 {
			sample.MemMB = parseHumanSizeMB(strings.TrimSpace(parts[0]))
			sample.MemLimitMB = parseHumanSizeMB(strings.TrimSpace(parts[1]))
		}
		if key := strings.TrimSpace(s.ID); key != "" {
			if len(key) > 12 {
				key = key[:12]
			}
			statsByID[key] = sample
		}
		if s.Name != "" {
			statsByID[strings.TrimPrefix(s.Name, "/")] = sample
		}
	}
	var list []model.DockerTelemetry
	for _, line := range strings.Split(string(psJSON), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var c psRow
		if json.Unmarshal([]byte(line), &c) != nil {
			continue
		}
		shortID := c.ID
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		name := shortID
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		stack := c.Labels["com.docker.compose.project"]
		if stack == "" {
			stack = "standalone"
		}
		portSet := make(map[string]bool)
		var portList []string
		for _, p := range c.Ports {
			if !portSet[p] {
				portSet[p] = true
				portList = append(portList, p)
			}
		}
		var vols []string
		for _, m := range c.Mounts.Structured {
			src := m.Source
			if src == "" {
				src = m.Name
			}
			mode := "ro"
			if (m.RW != nil && *m.RW) || strings.Contains(m.Mode, "r") {
				mode = "rw"
			}
			if src != "" && m.Destination != "" {
				vols = append(vols, fmt.Sprintf("%s:%s:%s", src, m.Destination, mode))
			}
		}
		for _, raw := range c.Mounts.Raw {
			if raw != "" {
				vols = append(vols, raw)
			}
		}
		var nets []string
		nets = append(nets, c.Networks...)
		sort.Strings(nets)
		status := "stopped"
		if c.State == "running" {
			status = "running"
		}
		st := statsByID[shortID]
		if st.CPUPct == 0 && st.MemMB == 0 {
			if byName, ok := statsByID[name]; ok {
				st = byName
			}
		}
		list = append(list, model.DockerTelemetry{
			ID:         shortID,
			Name:       name,
			Image:      c.Image,
			Stack:      stack,
			Status:     status,
			Uptime:     c.Status,
			Ports:      strings.Join(portList, " "),
			Network:    strings.Join(nets, ","),
			Volumes:    vols,
			CPUPct:     st.CPUPct,
			MemMB:      st.MemMB,
			MemLimitMB: st.MemLimitMB,
		})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list
}

// parseHumanSizeMB converts docker stats sizes ("10.5MiB", "1.9GiB", "512kB") to MB.
func parseHumanSizeMB(s string) float64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	mult := 1.0
	switch {
	case strings.HasSuffix(s, "GiB"):
		mult, s = 1024, strings.TrimSuffix(s, "GiB")
	case strings.HasSuffix(s, "MiB"):
		s = strings.TrimSuffix(s, "MiB")
	case strings.HasSuffix(s, "kB"), strings.HasSuffix(s, "KB"):
		mult = 1.0 / 1024
		s = strings.TrimSuffix(strings.TrimSuffix(s, "kB"), "KB")
	case strings.HasSuffix(s, "B"):
		mult = 1.0 / (1024 * 1024)
		s = strings.TrimSuffix(s, "B")
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		return 0
	}
	return v * mult
}
