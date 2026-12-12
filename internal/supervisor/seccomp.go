package supervisor

import (
	"net/netip"

	"github.com/egress-lock/egress-lock/internal/bpfengine"
)

// SeccompSupervisor implements Tier 2 (seccomp_unotify) userspace socket decision
// handling when CAP_BPF is unavailable on Linux. It delegates every intercepted
// connect(2)/sendto(2) sockaddr check to the shared BPF policy engine so Tier 1
// and Tier 2 enforce identical allowlists, metadata blocks, and rate limits.
type SeccompSupervisor struct {
	engine *bpfengine.MockEngine
}

// NewSeccompSupervisor creates a Tier 2 supervisor backed by a deterministic policy engine.
func NewSeccompSupervisor(engine *bpfengine.MockEngine) *SeccompSupervisor {
	return &SeccompSupervisor{engine: engine}
}

// HandleConnectNotification evaluates an intercepted connect()/sendto() syscall
// notification for process tgid and returns whether the kernel should CONTINUE
// the syscall (true) or return -EPERM (false).
func (s *SeccompSupervisor) HandleConnectNotification(tgid uint32, dstIP netip.Addr, dstPort uint16, proto uint8) (bool, bpfengine.Reason, uint32) {
	return s.engine.SimulateConnect(tgid, dstIP, dstPort, proto)
}
