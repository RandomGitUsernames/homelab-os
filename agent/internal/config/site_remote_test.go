package config

import "testing"

// TestDockerSourceIsRemote pins the dockerSource knob: split deployments read
// the container view from the gateway by default, and "local" makes the app
// host report its own Docker socket while gateway network data stays bridged.
func TestDockerSourceIsRemote(t *testing.T) {
	splitWithGateway := &SiteConfig{
		SplitGateway: true,
		GatewayNode:  GatewayNodeConfig{SSHHost: "203.0.113.1"},
	}
	if !splitWithGateway.DockerSourceIsRemote() {
		t.Fatal("split deployment with default dockerSource must read remote docker")
	}

	local := &SiteConfig{
		SplitGateway: true,
		GatewayNode:  GatewayNodeConfig{SSHHost: "203.0.113.1"},
		DockerSource: "local",
	}
	if local.DockerSourceIsRemote() {
		t.Fatal(`dockerSource "local" must read the app host's own docker`)
	}

	padded := &SiteConfig{
		SplitGateway: true,
		GatewayNode:  GatewayNodeConfig{SSHHost: "203.0.113.1"},
		DockerSource: "  LOCAL  ",
	}
	if padded.DockerSourceIsRemote() {
		t.Fatal(`dockerSource "LOCAL" (padded) must read the app host's own docker`)
	}

	nonSplit := &SiteConfig{GatewayNode: GatewayNodeConfig{SSHHost: "203.0.113.1"}}
	if nonSplit.DockerSourceIsRemote() {
		t.Fatal("non-split deployment must read local docker")
	}

	noHost := &SiteConfig{SplitGateway: true}
	if noHost.DockerSourceIsRemote() {
		t.Fatal("split without sshHost must not report remote docker")
	}

	var nilCfg *SiteConfig
	if nilCfg.DockerSourceIsRemote() {
		t.Fatal("nil config must not report remote docker")
	}
}
