package dnsstub

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/egress-lock/egress-lock/internal/bpfengine"
	"github.com/egress-lock/egress-lock/internal/lockfile"
	"github.com/miekg/dns"
)

const (
	DefaultListenAddrV4 = "127.0.0.1:5353"
	DefaultListenAddrV6 = "[::1]:5353"
	MinPostTTLGraceSec  = 300
)

// LearnedRecord tracks a DNS (ip -> canonical_fqdn, ttl) observation captured during learn mode.
type LearnedRecord struct {
	IP        netip.Addr `json:"ip"`
	FQDN      string     `json:"fqdn"`
	TTLSec    uint32     `json:"ttl_sec"`
	Observed  time.Time  `json:"observed"`
	ExpiresAt time.Time  `json:"expires_at"`
}

// AllowBinding maps an allowlisted FQDN to the BPF exact_allow_map parameters
// that must be hydrated whenever DNS returns A/AAAA records for that hostname.
type AllowBinding struct {
	FQDN     string
	BinaryID uint32
	Port     uint16
	Proto    uint8
	RuleID   uint32
}

// Stub is the embedded 127.0.0.1:5353 / [::1]:5353 DNS forwarder.
// It correlates queries via socket cookie (when present in dns_orig_map), forwards to
// the original resolver, logs (ip -> canonical_fqdn, ttl) in learn mode, and inserts
// resolved A/AAAA IPs for allowlisted lockfile FQDNs into exact_allow_map with a
// mandatory 300-second post-TTL grace window so CDN/Cloudflare IP rotation never drops.
type Stub struct {
	engine       bpfengine.Engine
	upstreamAddr string
	graceSec     int
	learnMode    bool
	nowFunc      func() time.Time

	mu       sync.RWMutex
	bindings map[string][]AllowBinding // normalized FQDN -> bindings
	ipToFQDN map[netip.Addr]LearnedRecord
	udpSrv   *dns.Server
	tcpSrv   *dns.Server
	client   *dns.Client
}

// Options configures the embedded DNS stub.
type Options struct {
	Engine       bpfengine.Engine
	UpstreamAddr string
	GraceSec     int
	LearnMode    bool
	NowFunc      func() time.Time
}

// New creates a new embedded DNS forwarder & BPF allowlist hydrator.
func New(opts Options) *Stub {
	grace := opts.GraceSec
	if grace < MinPostTTLGraceSec {
		grace = MinPostTTLGraceSec
	}
	upstream := opts.UpstreamAddr
	if upstream == "" {
		upstream = discoverSystemResolver()
	}
	nowFn := opts.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Stub{
		engine:       opts.Engine,
		upstreamAddr: upstream,
		graceSec:     grace,
		learnMode:    opts.LearnMode,
		nowFunc:      nowFn,
		bindings:     make(map[string][]AllowBinding),
		ipToFQDN:     make(map[netip.Addr]LearnedRecord),
		client: &dns.Client{
			Timeout: 4 * time.Second,
		},
	}
}

// RegisterBinding registers an allowlisted FQDN binding so resolved A/AAAA IPs are
// automatically inserted into exact_allow_map with TTL + 300s post-TTL grace.
func (s *Stub) RegisterBinding(b AllowBinding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fqdn := lockfile.NormalizeFQDN(b.FQDN)
	b.FQDN = fqdn
	s.bindings[fqdn] = append(s.bindings[fqdn], b)
}

// Start launches the embedded UDP and TCP DNS listeners on listenAddr (e.g., 127.0.0.1:5353).
func (s *Stub) Start(ctx context.Context, listenAddr string) error {
	if listenAddr == "" {
		listenAddr = DefaultListenAddrV4
	}
	mux := dns.NewServeMux()
	mux.HandleFunc(".", s.handleDNS)

	pc, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen udp %s: %w", listenAddr, err)
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		_ = pc.Close()
		return fmt.Errorf("listen tcp %s: %w", listenAddr, err)
	}

	s.udpSrv = &dns.Server{PacketConn: pc, Handler: mux}
	s.tcpSrv = &dns.Server{Listener: ln, Handler: mux}

	go func() { _ = s.udpSrv.ActivateAndServe() }()
	go func() { _ = s.tcpSrv.ActivateAndServe() }()

	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()
	return nil
}

// Close shuts down the embedded DNS listeners.
func (s *Stub) Close() error {
	if s.udpSrv != nil {
		_ = s.udpSrv.Shutdown()
	}
	if s.tcpSrv != nil {
		_ = s.tcpSrv.Shutdown()
	}
	return nil
}

// ResolveUpstreamForCookie looks up the original port-53 resolver stored by BPF
// in dns_orig_map for socket cookie, falling back to the default system resolver.
func (s *Stub) ResolveUpstreamForCookie(cookie uint64) string {
	if cookie != 0 && s.engine != nil {
		if orig, ok := s.engine.LookupDNSOrig(cookie); ok && orig.OrigIP.IsValid() {
			port := orig.OrigPort
			if port == 0 {
				port = 53
			}
			return net.JoinHostPort(orig.OrigIP.String(), fmt.Sprintf("%d", port))
		}
	}
	return s.upstreamAddr
}

func (s *Stub) handleDNS(w dns.ResponseWriter, r *dns.Msg) {
	upstream := s.upstreamAddr
	resp, _, err := s.client.Exchange(r, upstream)
	if err != nil || resp == nil {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeServerFailure)
		_ = w.WriteMsg(m)
		return
	}

	if len(r.Question) > 0 {
		qname := lockfile.NormalizeFQDN(r.Question[0].Name)
		s.ProcessAnswerMessage(qname, resp)
	}

	_ = w.WriteMsg(resp)
}

// ProcessAnswerMessage extracts A/AAAA records from a DNS response, records
// (ip -> canonical_fqdn, ttl) mappings, and hydrates exact_allow_map with
// TTL + mandatory 300s post-TTL grace window.
func (s *Stub) ProcessAnswerMessage(qname string, resp *dns.Msg) int {
	fqdn := lockfile.NormalizeFQDN(qname)
	var ips []netip.Addr
	var minTTL uint32

	for _, ans := range resp.Answer {
		switch rr := ans.(type) {
		case *dns.A:
			if addr, ok := netip.AddrFromSlice(rr.A); ok {
				ips = append(ips, addr.Unmap())
				if minTTL == 0 || rr.Hdr.Ttl < minTTL {
					minTTL = rr.Hdr.Ttl
				}
			}
		case *dns.AAAA:
			if addr, ok := netip.AddrFromSlice(rr.AAAA); ok {
				ips = append(ips, addr.Unmap())
				if minTTL == 0 || rr.Hdr.Ttl < minTTL {
					minTTL = rr.Hdr.Ttl
				}
			}
		}
	}

	if len(ips) == 0 {
		return 0
	}
	return s.IngestResolution(fqdn, ips, minTTL)
}

// IngestResolution records resolved IPs for fqdn and hydrates exact_allow_map
// with expiresAt = now + ttl + max(graceSec, 300s).
func (s *Stub) IngestResolution(fqdn string, ips []netip.Addr, ttlSec uint32) int {
	canonical := lockfile.NormalizeFQDN(fqdn)
	now := s.nowFunc()
	effectiveTTL := time.Duration(ttlSec) * time.Second
	grace := time.Duration(s.graceSec) * time.Second
	if grace < MinPostTTLGraceSec*time.Second {
		grace = MinPostTTLGraceSec * time.Second
	}
	expiresAt := now.Add(effectiveTTL + grace)

	s.mu.Lock()
	for _, rawIP := range ips {
		ip := rawIP.Unmap()
		s.ipToFQDN[ip] = LearnedRecord{
			IP:        ip,
			FQDN:      canonical,
			TTLSec:    ttlSec,
			Observed:  now,
			ExpiresAt: expiresAt,
		}
	}
	bindings := append([]AllowBinding(nil), s.bindings[canonical]...)
	s.mu.Unlock()

	inserted := 0
	if s.engine != nil && len(bindings) > 0 {
		for _, ip := range ips {
			for _, b := range bindings {
				err := s.engine.UpsertExactAllow(bpfengine.ExactRuleEntry{
					BinaryID:  b.BinaryID,
					DstIP:     ip.Unmap(),
					DstPort:   b.Port,
					Proto:     b.Proto,
					RuleID:    b.RuleID,
					ExpiresAt: expiresAt,
				})
				if err == nil {
					inserted++
				}
			}
		}
	}
	return inserted
}

// LookupFQDN returns the most recently observed canonical FQDN for an IP.
func (s *Stub) LookupFQDN(ip netip.Addr) (LearnedRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.ipToFQDN[ip.Unmap()]
	return rec, ok
}

// LearnedMappings returns a snapshot of all observed (ip -> fqdn, ttl) records.
func (s *Stub) LearnedMappings() []LearnedRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]LearnedRecord, 0, len(s.ipToFQDN))
	for _, rec := range s.ipToFQDN {
		out = append(out, rec)
	}
	return out
}

func discoverSystemResolver() string {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return "1.1.1.1:53"
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "nameserver ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[1] != "127.0.0.1" && fields[1] != "::1" {
				return net.JoinHostPort(fields[1], "53")
			}
		}
	}
	return "1.1.1.1:53"
}
