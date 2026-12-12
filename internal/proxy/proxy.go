package proxy

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/egress-lock/egress-lock/internal/bpfengine"
	"github.com/egress-lock/egress-lock/internal/lockfile"
)

// LocalProxy implements Tier 3 (local_proxy) degraded mode for nodeless sandboxes
// (AWS Fargate, Cloud Run gVisor, macOS) via explicit HTTP_PROXY / HTTPS_PROXY.
type LocalProxy struct {
	lock      *lockfile.Lockfile
	mode      bpfengine.Mode
	getenv    func(string) string
	server    *http.Server
	ln        net.Listener
	mu        sync.Mutex
	observed  []lockfile.AuditCandidate
	rateState map[uint32]*bucketState
}

type bucketState struct {
	tokens     float64
	lastRefill time.Time
	maxPerMin  uint32
	burst      uint32
}

// New creates a Tier 3 local HTTP/HTTPS CONNECT proxy bound to a Lockfile.
func New(lf *lockfile.Lockfile, mode bpfengine.Mode, getenv func(string) string) *LocalProxy {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	p := &LocalProxy{
		lock:      lf,
		mode:      mode,
		getenv:    getenv,
		rateState: make(map[uint32]*bucketState),
	}
	if lf != nil {
		for _, r := range lf.Rules {
			if r.Limits != nil && r.Limits.MaxConnPerMin > 0 {
				burst := r.Limits.Burst
				if burst == 0 {
					burst = r.Limits.MaxConnPerMin
				}
				p.rateState[r.RuleID] = &bucketState{
					tokens:     float64(burst),
					lastRefill: time.Now(),
					maxPerMin:  r.Limits.MaxConnPerMin,
					burst:      burst,
				}
			}
		}
	}
	return p
}

// Start binds to listenAddr (e.g., "127.0.0.1:0" or "127.0.0.1:18080") and serves proxy traffic.
func (p *LocalProxy) Start(ctx context.Context, listenAddr string) (string, error) {
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return "", err
	}
	p.ln = ln
	p.server = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = p.server.Serve(ln)
	}()
	go func() {
		<-ctx.Done()
		_ = p.Close()
	}()
	return "http://" + ln.Addr().String(), nil
}

// Close shuts down the local proxy.
func (p *LocalProxy) Close() error {
	if p.server != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return p.server.Shutdown(ctx)
	}
	return nil
}

// Observed returns a snapshot of recorded audit/learn candidates.
func (p *LocalProxy) Observed() []lockfile.AuditCandidate {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]lockfile.AuditCandidate, len(p.observed))
	copy(out, p.observed)
	return out
}

func (p *LocalProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host, port := splitHostPortDefault(r.Host, r.Method == http.MethodConnect)
	allowed, reason := p.evaluate(host, port)
	if !allowed {
		http.Error(w, fmt.Sprintf("egress-lock denied (%s): %s:%d", reason, host, port), http.StatusForbidden)
		return
	}

	if r.Method == http.MethodConnect {
		p.handleConnect(w, r, net.JoinHostPort(host, strconv.Itoa(int(port))))
		return
	}
	p.handleHTTP(w, r)
}

func (p *LocalProxy) evaluate(host string, port uint16) (bool, string) {
	norm := lockfile.NormalizeFQDN(host)

	// Block AWS/GCP/Azure metadata IP by default
	if p.lock == nil || p.lock.Defaults.BlockMetadataEndpoints {
		if norm == lockfile.AWSMetadataIPv4 || norm == lockfile.AWSMetadataIPv6 {
			p.record(lockfile.AuditCandidate{
				DstIP:     norm,
				Port:      port,
				Proto:     "tcp",
				Reason:    "metadata_blocked",
				Action:    actionForMode(p.mode),
				Timestamp: time.Now().UTC().Format(time.RFC3339),
			})
			return p.mode != bpfengine.ModeEnforce, "metadata_blocked"
		}
	}

	if p.mode == bpfengine.ModeLearn || p.lock == nil {
		p.record(lockfile.AuditCandidate{
			FQDN:      norm,
			Port:      port,
			Proto:     "tcp",
			Reason:    "learned",
			Action:    "allow",
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
		return true, "allowed"
	}

	for _, rule := range p.lock.Rules {
		if rule.Proto != "" && rule.Proto != "tcp" {
			continue
		}
		if rule.Port != 0 && rule.Port != port {
			continue
		}
		effFQDN := lockfile.ResolveEffectiveFQDN(rule, p.getenv)
		if effFQDN != "" && effFQDN == norm {
			if !p.consumeRate(rule.RuleID) {
				p.record(lockfile.AuditCandidate{
					FQDN:      norm,
					Port:      port,
					Proto:     "tcp",
					Reason:    "rate_limited",
					Action:    actionForMode(p.mode),
					Timestamp: time.Now().UTC().Format(time.RFC3339),
				})
				return p.mode != bpfengine.ModeEnforce, "rate_limited"
			}
			return true, "allowed"
		}
		if rule.CIDR != "" {
			if ip, err := netip.ParseAddr(norm); err == nil {
				if pfx, err := netip.ParsePrefix(rule.CIDR); err == nil && pfx.Contains(ip) {
					if !p.consumeRate(rule.RuleID) {
						return p.mode != bpfengine.ModeEnforce, "rate_limited"
					}
					return true, "allowed"
				}
			}
		}
	}

	p.record(lockfile.AuditCandidate{
		FQDN:      norm,
		Port:      port,
		Proto:     "tcp",
		Reason:    "not_allowlisted",
		Action:    actionForMode(p.mode),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})
	return p.mode != bpfengine.ModeEnforce, "not_allowlisted"
}

func (p *LocalProxy) consumeRate(ruleID uint32) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	b, ok := p.rateState[ruleID]
	if !ok || b.maxPerMin == 0 {
		return true
	}
	now := time.Now()
	elapsed := now.Sub(b.lastRefill).Seconds()
	if elapsed > 0 {
		b.tokens += (elapsed / 60.0) * float64(b.maxPerMin)
		if b.tokens > float64(b.burst) {
			b.tokens = float64(b.burst)
		}
	}
	b.lastRefill = now
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func (p *LocalProxy) record(c lockfile.AuditCandidate) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.observed = append(p.observed, c)
}

func (p *LocalProxy) handleConnect(w http.ResponseWriter, r *http.Request, addr string) {
	dst, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = dst.Close()
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		_ = dst.Close()
		return
	}
	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	go func() {
		defer dst.Close()
		defer clientConn.Close()
		_, _ = io.Copy(dst, clientConn)
	}()
	go func() {
		defer dst.Close()
		defer clientConn.Close()
		_, _ = io.Copy(clientConn, dst)
	}()
}

func (p *LocalProxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	resp, err := http.DefaultTransport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func splitHostPortDefault(hostport string, isConnect bool) (string, uint16) {
	h, p, err := net.SplitHostPort(hostport)
	if err == nil {
		pn, _ := strconv.Atoi(p)
		return h, uint16(pn)
	}
	if isConnect {
		return strings.Trim(hostport, "[]"), 443
	}
	return strings.Trim(hostport, "[]"), 80
}

func actionForMode(mode bpfengine.Mode) string {
	if mode == bpfengine.ModeEnforce {
		return "deny"
	}
	return "audit"
}
