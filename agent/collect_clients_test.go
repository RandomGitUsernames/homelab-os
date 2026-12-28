package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLeaselessClientsStayWhileAssociated(t *testing.T) {
	installTestSite(t)
	const (
		quiet, gone, wired, moved, renewed = "02:00:00:00:00:71", "02:00:00:00:00:72", "02:00:00:00:00:73", "02:00:00:00:00:74", "02:00:00:00:00:75"
	)
	neigh := "192.0.2.71 lladdr " + quiet + " STALE\n" +
		"192.0.2.72 lladdr " + gone + " STALE\n" +
		"192.0.2.73 lladdr " + wired + " STALE\n" +
		"192.0.2.74 lladdr " + moved + " STALE\n" +
		"192.0.2.75 lladdr " + moved + " REACHABLE\n" +
		"192.0.2.76 lladdr " + renewed + " STALE\n" +
		"192.0.2.77 lladdr " + renewed + " STALE\n"
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "ip"), []byte("#!/bin/sh\ncat <<'EOF'\n"+neigh+"EOF\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	aps := map[string]apClientInfo{
		quiet:   {Online: true, UplinkNode: "ap-main"},
		gone:    {Online: false, UplinkNode: "ap-main"},
		moved:   {Online: true, UplinkNode: "ap-main"},
		renewed: {Online: true, UplinkNode: "ap-main"},
	}
	byMAC := map[string]*ClientTelemetry{}
	mergeIPv4Neighbors(byMAC, nil, aps, map[string]int{"192.0.2.72": 1, "192.0.2.73": 2, "192.0.2.76": 1, "192.0.2.77": 30}, activeSite())
	if c := byMAC[quiet]; c == nil || !c.Online {
		t.Errorf("a quiet device still on Wi-Fi dropped out: %+v", c)
	}
	if c := byMAC[gone]; c != nil {
		t.Errorf("a device that left Wi-Fi is listed: %+v", c)
	}
	if c := byMAC[wired]; c == nil || c.Conns != 2 {
		t.Errorf("a wired device with connections dropped out: %+v", c)
	}
	if c := byMAC[renewed]; c == nil || c.IP != "192.0.2.77" {
		t.Errorf("the address in use must win over leftovers: %+v", c)
	}
	if c := byMAC[moved]; c == nil || c.IP != "192.0.2.75" {
		t.Errorf("the reachable address must win over the old one: %+v", c)
	}
}

// TestClientClassificationRequiresEvidence locks the evidence-based band/online
// classification: a lease-only device with a lingering conntrack count stays
// unknown/offline, a fresh neighbor confirmation promotes to wired/online, and
// a device that loses its evidence keeps its last known type but goes offline.
func TestClientClassificationRequiresEvidence(t *testing.T) {
	installTestSite(t)
	a := &Agent{clients: agentClientIdentity{lastKnownTypes: make(map[string]clientLastKnown)}}

	const leaseOnly, freshNeigh, wasWifi = "02:00:00:00:00:A1", "02:00:00:00:00:A2", "02:00:00:00:00:A3"
	byMAC := map[string]*ClientTelemetry{
		leaseOnly:  {MAC: leaseOnly, IP: "192.0.2.101", Band: "unknown", Online: false, UplinkNode: "router", Conns: 3},
		freshNeigh: {MAC: freshNeigh, IP: "192.0.2.102", Band: "unknown", Online: false, UplinkNode: "router"},
		wasWifi:    {MAC: wasWifi, IP: "192.0.2.103", Band: "unknown", Online: false, UplinkNode: "router"},
	}
	// wasWifi was positively observed on 5g earlier and now has no evidence at all.
	a.clients.lastKnownTypes[wasWifi] = clientLastKnown{Band: "5g", SSID: "Chattogram", UplinkNode: "ap-main"}

	bestByIP := map[string]string{"192.0.2.101": leaseOnly, "192.0.2.102": freshNeigh, "192.0.2.103": wasWifi}
	neighReachable := map[string]bool{freshNeigh: true} // only freshNeigh has fresh confirmation

	find := func(list []ClientTelemetry, mac string) *ClientTelemetry {
		for i := range list {
			if list[i].MAC == mac {
				return &list[i]
			}
		}
		return nil
	}

	list, _, _, _ := buildClientsAndIPv4Maps(a, byMAC, bestByIP, map[string]apClientInfo{}, neighReachable)

	if c := find(list, leaseOnly); c == nil || c.Band != "unknown" || c.Online {
		t.Errorf("lease-only device with lingering conntrack must stay unknown/offline: %+v", c)
	}
	if c := find(list, freshNeigh); c == nil || c.Band != "wired" || !c.Online || c.SSID != "Wired (Ethernet)" {
		t.Errorf("fresh neighbor confirmation must promote to wired/online: %+v", c)
	}
	if c := find(list, wasWifi); c == nil || c.Band != "5g" || c.SSID != "Chattogram" || c.UplinkNode != "ap-main" || c.Online {
		t.Errorf("offline device must keep last known wifi type and stay offline: %+v", c)
	}

	// A fresh cycle (byMAC rebuilt as readClients does) where freshNeigh lost its
	// confirmation: the wired type is retained from lastKnownTypes, online drops.
	byMAC2 := map[string]*ClientTelemetry{
		freshNeigh: {MAC: freshNeigh, IP: "192.0.2.102", Band: "unknown", Online: false, UplinkNode: "router"},
	}
	list2, _, _, _ := buildClientsAndIPv4Maps(a, byMAC2, map[string]string{"192.0.2.102": freshNeigh}, map[string]apClientInfo{}, map[string]bool{})
	if c := find(list2, freshNeigh); c == nil || c.Band != "wired" || c.Online {
		t.Errorf("after evidence loss the wired type is kept but the device is offline: %+v", c)
	}
}
