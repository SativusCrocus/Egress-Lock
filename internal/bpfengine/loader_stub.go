//go:build !linux

package bpfengine

import "fmt"

// LoadLinuxEngine is unavailable on non-Linux hosts; callers fall back to Tier 3 or MockEngine.
func LoadLinuxEngine(elfPath string, cgroupPath string) (Engine, error) {
	return nil, fmt.Errorf("Tier 1 cgroup_ebpf is only supported on Linux; use Tier 3 local_proxy or MockEngine")
}
