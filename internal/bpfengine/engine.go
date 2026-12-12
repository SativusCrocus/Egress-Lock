package bpfengine

import (
	"context"
	"net/netip"
	"time"
)

// Mode mirrors EGRESS_MODE_* in bpf/egress_lock.h.
type Mode uint32

const (
	ModeEnforce     Mode = 0
	ModeAuditCanary Mode = 1
	ModeLearn       Mode = 2
)

// Action mirrors ACTION_* in bpf/egress_lock.h.
type Action uint8

const (
	ActionAllow Action = 0
	ActionDeny  Action = 1
	ActionAudit Action = 2
)

func (a Action) String() string {
	switch a {
	case ActionAllow:
		return "allow"
	case ActionDeny:
		return "deny"
	case ActionAudit:
		return "audit"
	default:
		return "unknown"
	}
}

// Reason mirrors REASON_* in bpf/egress_lock.h.
type Reason uint8

const (
	ReasonAllowed         Reason = 0
	ReasonNotAllowlisted  Reason = 1
	ReasonMetadataBlocked Reason = 2
	ReasonDoHDoTBlocked   Reason = 3
	ReasonRateLimited     Reason = 4
	ReasonDNSRedirected   Reason = 5
	ReasonTTLExpired      Reason = 6
)

func (r Reason) String() string {
	switch r {
	case ReasonAllowed:
		return "allowed"
	case ReasonNotAllowlisted:
		return "not_allowlisted"
	case ReasonMetadataBlocked:
		return "metadata_blocked"
	case ReasonDoHDoTBlocked:
		return "doh_dot_blocked"
	case ReasonRateLimited:
		return "rate_limited"
	case ReasonDNSRedirected:
		return "dns_redirected"
	case ReasonTTLExpired:
		return "ttl_expired"
	default:
		return "unknown"
	}
}

// Config mirrors struct egress_config in bpf/egress_lock.h.
type Config struct {
	Mode                 Mode
	BlockMetadata        bool
	BlockUnlistedDoHDoT  bool
	DNSStubPort          uint16
	DNSRedirectEnabled   bool
	EmitAllowedEvents    bool
}

// ExactRuleEntry represents an exact IP/port/proto allowlist record in exact_allow_map.
type ExactRuleEntry struct {
	BinaryID  uint32
	DstIP     netip.Addr
	DstPort   uint16
	Proto     uint8 // 6 = TCP, 17 = UDP
	RuleID    uint32
	ExpiresAt time.Time // zero means never expires
}

// CIDRRuleEntry represents an LPM trie prefix record in cidr_allow_map.
type CIDRRuleEntry struct {
	BinaryID  uint32
	Prefix    netip.Prefix
	DstPort   uint16
	Proto     uint8
	RuleID    uint32
	ExpiresAt time.Time
}

// RateBucketConfig configures an atomic kernel token bucket in rate_bucket_map.
type RateBucketConfig struct {
	RuleID        uint32
	MaxConnPerMin uint32
	Burst         uint32
}

// DNSOrigDest stores the original port-53 resolver destination keyed by socket cookie.
type DNSOrigDest struct {
	Cookie   uint64
	OrigIP   netip.Addr
	OrigPort uint16
	Proto    uint8
	TGID     uint32
	BinaryID uint32
}

// Event is a decoded ringbuf anomaly / telemetry event from BPF_MAP_TYPE_RINGBUF.
type Event struct {
	Timestamp time.Time
	TGID      uint32
	BinaryID  uint32
	RuleID    uint32
	DstIP     netip.Addr
	DstPort   uint16
	Proto     uint8
	Action    Action
	Reason    Reason
	Comm      string
}

// Engine abstracts the kernel eBPF maps & programs so both the real Linux cilium/ebpf
// loader and the portable userspace/mock BPF engine share identical policy semantics.
type Engine interface {
	SetConfig(cfg Config) error
	RegisterExec(tgid uint32, binaryID uint32, comm string) error
	UpsertExactAllow(entry ExactRuleEntry) error
	DeleteExactAllow(binaryID uint32, dstIP netip.Addr, dstPort uint16, proto uint8) error
	UpsertCIDRAllow(entry CIDRRuleEntry) error
	SetRateBucket(cfg RateBucketConfig) error
	PutDNSOrig(dest DNSOrigDest) error
	LookupDNSOrig(cookie uint64) (DNSOrigDest, bool)
	Events(ctx context.Context) (<-chan Event, error)
	Close() error
}

// ProtoNumber converts "tcp"/"udp" to IPPROTO_TCP (6) / IPPROTO_UDP (17).
func ProtoNumber(proto string) uint8 {
	if proto == "udp" || proto == "UDP" {
		return 17
	}
	return 6
}

// ProtoName converts IPPROTO_TCP/UDP to lowercase string.
func ProtoName(p uint8) string {
	if p == 17 {
		return "udp"
	}
	return "tcp"
}
