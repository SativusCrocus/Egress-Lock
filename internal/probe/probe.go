package probe

import (
	"fmt"
	"os"
	"runtime"
	"strings"
)

// Tier identifies the enforcement backend selected at startup.
type Tier string

const (
	TierCgroupEBPF    Tier = "cgroup_ebpf"
	TierSeccompNotify Tier = "seccomp_unotify"
	TierLocalProxy    Tier = "local_proxy"
)

// Capabilities summarizes the kernel and runtime probe results.
type Capabilities struct {
	OS              string `json:"os"`
	Arch            string `json:"arch"`
	SelectedTier    Tier   `json:"selected_tier"`
	HasCgroupV2     bool   `json:"has_cgroup_v2"`
	HasCapBPF       bool   `json:"has_cap_bpf"`
	HasCapNetAdmin  bool   `json:"has_cap_net_admin"`
	HasSeccompUnot  bool   `json:"has_seccomp_unotify"`
	IsGVisor        bool   `json:"is_gvisor"`
	CgroupPath      string `json:"cgroup_path,omitempty"`
	Reason          string `json:"reason"`
	UsesBPFLSM      bool   `json:"uses_bpf_lsm"` // Always false by late-2026 portability design
}

// Detect probes the local OS/kernel at startup and chooses Tier 1, Tier 2, or Tier 3.
// It never requires or uses BPF_PROG_TYPE_LSM.
func Detect() Capabilities {
	caps := Capabilities{
		OS:         runtime.GOOS,
		Arch:       runtime.GOARCH,
		UsesBPFLSM: false,
	}

	if runtime.GOOS != "linux" {
		caps.SelectedTier = TierLocalProxy
		caps.Reason = fmt.Sprintf("non-Linux host (%s): using Tier 3 local_proxy + DNS stub", runtime.GOOS)
		return caps
	}

	// Detect gVisor / nodeless sandboxes (Cloud Run / Fargate microVM without cgroup_ebpf)
	if ver, err := os.ReadFile("/proc/version"); err == nil {
		v := strings.ToLower(string(ver))
		if strings.Contains(v, "gvisor") || strings.Contains(v, "runsc") {
			caps.IsGVisor = true
			caps.SelectedTier = TierLocalProxy
			caps.Reason = "gVisor sandbox detected: using Tier 3 local_proxy + DNS stub degraded mode"
			return caps
		}
	}

	// Check cgroup v2 unified hierarchy
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err == nil {
		caps.HasCgroupV2 = true
		caps.CgroupPath = detectSelfCgroupV2()
	}

	// Parse effective capabilities from /proc/self/status (CapEff bitmask)
	capEff := readCapEff()
	const (
		capNetAdminBit = 12
		capSysAdminBit = 21
		capBPFBit      = 39
	)
	caps.HasCapNetAdmin = (capEff&(1<<capNetAdminBit)) != 0 || (capEff&(1<<capSysAdminBit)) != 0
	caps.HasCapBPF = (capEff&(1<<capBPFBit)) != 0 || (capEff&(1<<capSysAdminBit)) != 0

	// Check seccomp_unotify availability (Linux 5.0+ with CONFIG_SECCOMP_FILTER)
	if _, err := os.Stat("/proc/sys/kernel/seccomp/actions_avail"); err == nil {
		if b, err := os.ReadFile("/proc/sys/kernel/seccomp/actions_avail"); err == nil {
			if strings.Contains(string(b), "user_notif") {
				caps.HasSeccompUnot = true
			}
		}
	}

	// Tier selection
	if caps.HasCgroupV2 && caps.HasCapBPF && caps.HasCapNetAdmin {
		caps.SelectedTier = TierCgroupEBPF
		caps.Reason = "Linux cgroup v2 + CAP_BPF + CAP_NET_ADMIN available: full Tier 1 cgroup_sock_addr enforcement"
		return caps
	}

	if caps.HasSeccompUnot {
		caps.SelectedTier = TierSeccompNotify
		caps.Reason = "CAP_BPF unavailable: falling back to Tier 2 seccomp_unotify userspace socket supervisor"
		return caps
	}

	caps.SelectedTier = TierLocalProxy
	caps.Reason = "neither CAP_BPF nor seccomp_unotify available: falling back to Tier 3 local_proxy + DNS stub"
	return caps
}

func readCapEff() uint64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				var mask uint64
				fmt.Sscanf(fields[1], "%x", &mask)
				return mask
			}
		}
	}
	return 0
}

func detectSelfCgroupV2() string {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "/sys/fs/cgroup"
	}
	for _, line := range strings.Split(string(b), "\n") {
		// Unified cgroup v2 line format: "0::/path/to/cgroup"
		if strings.HasPrefix(line, "0::") {
			rel := strings.TrimPrefix(line, "0::")
			if rel == "" || rel == "/" {
				return "/sys/fs/cgroup"
			}
			return "/sys/fs/cgroup" + rel
		}
	}
	return "/sys/fs/cgroup"
}
