package config

import "strings"

// RemoteGatewayEnabled reports whether the gateway is a separate device that is
// monitored read-only over SSH. It requires both the splitGateway flag and a
// reachable sshHost in gatewayNode.
func (s *SiteConfig) RemoteGatewayEnabled() bool {
	return s != nil && s.SplitGateway && strings.TrimSpace(s.GatewayNode.SSHHost) != ""
}

// DockerSourceIsRemote reports whether the container view is read from the
// remote gateway. Split deployments default to the gateway; setting
// dockerSource to "local" makes the app host report its own containers.
func (s *SiteConfig) DockerSourceIsRemote() bool {
	if s == nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(s.DockerSource), "local") {
		return false
	}
	return s.RemoteGatewayEnabled()
}

// ControlsDisabled reports whether network-changing features (firewall, device
// blocking, bandwidth controls, proxy switching) must stay off. In a split
// deployment the kernel enforcement point lives on the gateway, not the app host.
func (s *SiteConfig) ControlsDisabled() bool {
	return s != nil && s.SplitGateway
}

// WANInterfaceName returns the gateway WAN interface name used for port roles
// and WAN rate sampling.
func (s *SiteConfig) WANInterfaceName() string {
	if s != nil && strings.TrimSpace(s.GatewayNode.WANInterface) != "" {
		return strings.TrimSpace(s.GatewayNode.WANInterface)
	}
	if s != nil && s.RemoteGatewayEnabled() {
		return "wan"
	}
	return "eth0"
}

// GatewayPortInterfaces returns the configured physical port interfaces of the
// gateway, in display order.
func (s *SiteConfig) GatewayPortInterfaces() []string {
	if s == nil {
		return nil
	}
	out := make([]string, 0, len(s.GatewayNode.PortInterfaces))
	for _, n := range s.GatewayNode.PortInterfaces {
		if n = strings.TrimSpace(n); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// GatewaySSHUser returns the SSH user used for gateway monitoring.
func (s *SiteConfig) GatewaySSHUser() string {
	if s != nil && strings.TrimSpace(s.GatewayNode.SSHUser) != "" {
		return strings.TrimSpace(s.GatewayNode.SSHUser)
	}
	return "root"
}

// GatewaySSHKey returns the SSH key path used for gateway monitoring.
func (s *SiteConfig) GatewaySSHKey() string {
	if s != nil && strings.TrimSpace(s.GatewayNode.SSHKeyPath) != "" {
		return strings.TrimSpace(s.GatewayNode.SSHKeyPath)
	}
	return "/root/.ssh/id_ed25519"
}

// GatewayLANBridge returns the gateway LAN bridge used for neighbour lookups.
func (s *SiteConfig) GatewayLANBridge() string {
	if s != nil && strings.TrimSpace(s.GatewayNode.LANBridge) != "" {
		return strings.TrimSpace(s.GatewayNode.LANBridge)
	}
	return "br-lan"
}
