package bpfengine

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

type mockExactKey struct {
	binaryID uint32
	ip       netip.Addr
	port     uint16
	proto    uint8
}

type mockRuleVal struct {
	ruleID    uint32
	expiresAt time.Time
}

type mockCIDRRecord struct {
	binaryID  uint32
	prefix    netip.Prefix
	port      uint16
	proto     uint8
	ruleID    uint32
	expiresAt time.Time
}

type mockRateBucket struct {
	tokensMilli   float64
	lastRefill    time.Time
	maxConnPerMin uint32
	burst         uint32
	droppedCount  uint64
}

type mockExec struct {
	binaryID uint32
	comm     string
}

// MockEngine is a deterministic, race-free userspace implementation of the exact
// bpf/egress_lock.c map & socket evaluation logic. It enables `go test ./...` on
// macOS and unprivileged containers while faithfully matching kernel behavior.
type MockEngine struct {
	mu          sync.Mutex
	cfg         Config
	nowFunc     func() time.Time
	execMap     map[uint32]mockExec
	exactMap    map[mockExactKey]mockRuleVal
	cidrList    []mockCIDRRecord
	rateBuckets map[uint32]*mockRateBucket
	dnsOrigMap  map[uint64]DNSOrigDest
	eventCh     chan Event
	closed      bool
}

// NewMockEngine constructs a userspace BPF engine with optional injectable clock.
func NewMockEngine(nowFunc func() time.Time) *MockEngine {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &MockEngine{
		cfg: Config{
			Mode:                ModeEnforce,
			BlockMetadata:       true,
			BlockUnlistedDoHDoT: true,
			DNSStubPort:         5353,
			DNSRedirectEnabled:  true,
		},
		nowFunc:     nowFunc,
		execMap:     make(map[uint32]mockExec),
		exactMap:    make(map[mockExactKey]mockRuleVal),
		rateBuckets: make(map[uint32]*mockRateBucket),
		dnsOrigMap:  make(map[uint64]DNSOrigDest),
		eventCh:     make(chan Event, 1024),
	}
}

func (m *MockEngine) SetConfig(cfg Config) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg = cfg
	return nil
}

func (m *MockEngine) RegisterExec(tgid uint32, binaryID uint32, comm string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if binaryID == 0 {
		binaryID = 1
	}
	m.execMap[tgid] = mockExec{binaryID: binaryID, comm: comm}
	return nil
}

func (m *MockEngine) UpsertExactAllow(entry ExactRuleEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := mockExactKey{
		binaryID: entry.BinaryID,
		ip:       entry.DstIP.Unmap(),
		port:     entry.DstPort,
		proto:    entry.Proto,
	}
	m.exactMap[k] = mockRuleVal{
		ruleID:    entry.RuleID,
		expiresAt: entry.ExpiresAt,
	}
	return nil
}

func (m *MockEngine) DeleteExactAllow(binaryID uint32, dstIP netip.Addr, dstPort uint16, proto uint8) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.exactMap, mockExactKey{
		binaryID: binaryID,
		ip:       dstIP.Unmap(),
		port:     dstPort,
		proto:    proto,
	})
	return nil
}

func (m *MockEngine) UpsertCIDRAllow(entry CIDRRuleEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec := mockCIDRRecord{
		binaryID:  entry.BinaryID,
		prefix:    entry.Prefix.Masked(),
		port:      entry.DstPort,
		proto:     entry.Proto,
		ruleID:    entry.RuleID,
		expiresAt: entry.ExpiresAt,
	}
	for i, existing := range m.cidrList {
		if existing.binaryID == rec.binaryID &&
			existing.prefix == rec.prefix &&
			existing.port == rec.port &&
			existing.proto == rec.proto {
			m.cidrList[i] = rec
			return nil
		}
	}
	m.cidrList = append(m.cidrList, rec)
	return nil
}

func (m *MockEngine) SetRateBucket(cfg RateBucketConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	burst := cfg.Burst
	if burst == 0 {
		burst = cfg.MaxConnPerMin
	}
	m.rateBuckets[cfg.RuleID] = &mockRateBucket{
		tokensMilli:   float64(burst) * 1000.0,
		lastRefill:    m.nowFunc(),
		maxConnPerMin: cfg.MaxConnPerMin,
		burst:         burst,
	}
	return nil
}

func (m *MockEngine) PutDNSOrig(dest DNSOrigDest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dnsOrigMap[dest.Cookie] = dest
	return nil
}

func (m *MockEngine) LookupDNSOrig(cookie uint64) (DNSOrigDest, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.dnsOrigMap[cookie]
	return v, ok
}

func (m *MockEngine) Events(ctx context.Context) (<-chan Event, error) {
	out := make(chan Event, 128)
	go func() {
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-m.eventCh:
				if !ok {
					return
				}
				select {
				case out <- ev:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out, nil
}

func (m *MockEngine) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.closed {
		m.closed = true
		close(m.eventCh)
	}
	return nil
}

// SimulateConnect evaluates a socket connect/sendmsg using the exact kernel
// decision order in bpf/egress_lock.c. Returns (allowed, reason, ruleID).
func (m *MockEngine) SimulateConnect(tgid uint32, dstIP netip.Addr, dstPort uint16, proto uint8) (bool, Reason, uint32) {
	m.mu.Lock()
	defer m.mu.Unlock()

	ip := dstIP.Unmap()
	now := m.nowFunc()
	exec := m.execMap[tgid]
	binaryID := exec.binaryID

	// Loopback always allowed (except DNS redirect handled separately)
	if ip.IsLoopback() {
		return true, ReasonAllowed, 0
	}

	// 1. Metadata endpoint protection (169.254.169.254 / fd00:ec2::254)
	if m.cfg.BlockMetadata && isMetadataAddr(ip) {
		act := ActionDeny
		allowed := false
		if m.cfg.Mode != ModeEnforce {
			act = ActionAudit
			allowed = true
		}
		m.emitLocked(Event{
			Timestamp: now, TGID: tgid, BinaryID: binaryID,
			DstIP: ip, DstPort: dstPort, Proto: proto,
			Action: act, Reason: ReasonMetadataBlocked, Comm: exec.comm,
		})
		return allowed, ReasonMetadataBlocked, 0
	}

	// 2. O(1) exact_allow_map lookup (binary-specific, then wildcard binaryID=0)
	val, found := m.exactMap[mockExactKey{binaryID: binaryID, ip: ip, port: dstPort, proto: proto}]
	if !found && binaryID != 0 {
		val, found = m.exactMap[mockExactKey{binaryID: 0, ip: ip, port: dstPort, proto: proto}]
	}

	// 3. Fallback LPM trie lookup in cidr_allow_map (longest prefix match)
	if !found {
		bestBits := -1
		for _, rec := range m.cidrList {
			if rec.binaryID != binaryID && rec.binaryID != 0 {
				continue
			}
			if rec.proto != 0 && rec.proto != proto {
				continue
			}
			if rec.port != 0 && rec.port != dstPort {
				continue
			}
			if rec.prefix.Contains(ip) {
				bits := rec.prefix.Bits()
				// Prefer binary-specific match over wildcard, then longest prefix
				score := bits
				if rec.binaryID == binaryID && binaryID != 0 {
					score += 1000
				}
				if score > bestBits {
					bestBits = score
					val = mockRuleVal{ruleID: rec.ruleID, expiresAt: rec.expiresAt}
					found = true
				}
			}
		}
	}

	if found {
		// Check TTL + 300s grace expiration
		if !val.expiresAt.IsZero() && now.After(val.expiresAt) {
			act := ActionDeny
			allowed := false
			if m.cfg.Mode != ModeEnforce {
				act = ActionAudit
				allowed = true
			}
			m.emitLocked(Event{
				Timestamp: now, TGID: tgid, BinaryID: binaryID, RuleID: val.ruleID,
				DstIP: ip, DstPort: dstPort, Proto: proto,
				Action: act, Reason: ReasonTTLExpired, Comm: exec.comm,
			})
			return allowed, ReasonTTLExpired, val.ruleID
		}

		// Check atomic kernel token bucket
		if !m.consumeTokenLocked(val.ruleID, now) {
			act := ActionDeny
			allowed := false
			if m.cfg.Mode != ModeEnforce {
				act = ActionAudit
				allowed = true
			}
			m.emitLocked(Event{
				Timestamp: now, TGID: tgid, BinaryID: binaryID, RuleID: val.ruleID,
				DstIP: ip, DstPort: dstPort, Proto: proto,
				Action: act, Reason: ReasonRateLimited, Comm: exec.comm,
			})
			return allowed, ReasonRateLimited, val.ruleID
		}

		if m.cfg.EmitAllowedEvents {
			m.emitLocked(Event{
				Timestamp: now, TGID: tgid, BinaryID: binaryID, RuleID: val.ruleID,
				DstIP: ip, DstPort: dstPort, Proto: proto,
				Action: ActionAllow, Reason: ReasonAllowed, Comm: exec.comm,
			})
		}
		return true, ReasonAllowed, val.ruleID
	}

	// 4. Unlisted destination
	reason := ReasonNotAllowlisted
	if m.cfg.BlockUnlistedDoHDoT && dstPort == 853 {
		reason = ReasonDoHDoTBlocked
	}
	act := ActionDeny
	allowed := false
	if m.cfg.Mode != ModeEnforce {
		act = ActionAudit
		allowed = true
	}
	m.emitLocked(Event{
		Timestamp: now, TGID: tgid, BinaryID: binaryID,
		DstIP: ip, DstPort: dstPort, Proto: proto,
		Action: act, Reason: reason, Comm: exec.comm,
	})
	return allowed, reason, 0
}

func (m *MockEngine) consumeTokenLocked(ruleID uint32, now time.Time) bool {
	b, ok := m.rateBuckets[ruleID]
	if !ok || b.maxConnPerMin == 0 {
		return true
	}
	capacity := float64(b.burst) * 1000.0
	if b.burst == 0 {
		capacity = float64(b.maxConnPerMin) * 1000.0
	}
	elapsed := now.Sub(b.lastRefill)
	if elapsed > 0 {
		added := (elapsed.Seconds() / 60.0) * float64(b.maxConnPerMin) * 1000.0
		b.tokensMilli += added
		if b.tokensMilli > capacity {
			b.tokensMilli = capacity
		}
	}
	b.lastRefill = now
	if b.tokensMilli < 1000.0 {
		b.droppedCount++
		return false
	}
	b.tokensMilli -= 1000.0
	return true
}

func (m *MockEngine) emitLocked(ev Event) {
	if m.closed {
		return
	}
	select {
	case m.eventCh <- ev:
	default:
	}
}

func isMetadataAddr(ip netip.Addr) bool {
	if ip == netip.MustParseAddr("169.254.169.254") {
		return true
	}
	if ip == netip.MustParseAddr("fd00:ec2::254") {
		return true
	}
	return false
}
