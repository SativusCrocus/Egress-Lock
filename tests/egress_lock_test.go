package tests

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/egress-lock/egress-lock/internal/bpfengine"
	"github.com/egress-lock/egress-lock/internal/dnsstub"
	"github.com/egress-lock/egress-lock/internal/identity"
	"github.com/egress-lock/egress-lock/internal/lockfile"
	"github.com/egress-lock/egress-lock/internal/proxy"
	rt "github.com/egress-lock/egress-lock/internal/runtime"
	"github.com/egress-lock/egress-lock/internal/supervisor"
)

// 1. Canonical egress.lock.json determinism
func TestCanonicalLockfileDeterminism(t *testing.T) {
	l1 := lockfile.New(lockfile.LearnedFrom{Command: "python3 app.py", DurationSec: 60})
	l1.Binaries = []lockfile.BinaryEntry{
		{Ref: "worker", Path: "/usr/bin/python3", Script: "/app/worker.py", SHA256: "BBBB"},
		{Ref: "api", Path: "/usr/local/bin/api", SHA256: "AAAA"},
	}
	l1.Rules = []lockfile.Rule{
		{FQDN: "API.STRIPE.COM.", Port: 443, Proto: "TCP", BinaryRef: "api"},
		{FQDN: "my-bucket.s3.us-east-1.amazonaws.com", Port: 443, Proto: "tcp", BinaryRef: "worker"},
		{FQDN: "api.stripe.com", Port: 443, Proto: "tcp", BinaryRef: "api"}, // duplicate
	}

	l2 := lockfile.New(lockfile.LearnedFrom{Command: "python3 app.py", DurationSec: 60})
	l2.Binaries = []lockfile.BinaryEntry{
		{Ref: "api", Path: "/usr/local/bin/api", SHA256: "aaaa"},
		{Ref: "worker", Path: "/usr/bin/python3", Script: "/app/worker.py", SHA256: "bbbb"},
	}
	l2.Rules = []lockfile.Rule{
		{FQDN: "my-bucket.s3.us-east-1.amazonaws.com.", Port: 443, Proto: "tcp", BinaryRef: "worker"},
		{FQDN: "api.stripe.com", Port: 443, Proto: "tcp", BinaryRef: "api"},
	}

	b1, err := l1.MarshalCanonical()
	if err != nil {
		t.Fatalf("marshal l1: %v", err)
	}
	b2, err := l2.MarshalCanonical()
	if err != nil {
		t.Fatalf("marshal l2: %v", err)
	}

	if string(b1) != string(b2) {
		t.Fatalf("canonical output is not deterministic:\n--- l1 ---\n%s\n--- l2 ---\n%s", b1, b2)
	}
	if l1.LockSHA256 == "" || l1.LockSHA256 != l2.LockSHA256 {
		t.Fatalf("lock_sha256 mismatch: %q vs %q", l1.LockSHA256, l2.LockSHA256)
	}
	if len(l1.Rules) != 2 {
		t.Fatalf("expected 2 deduplicated rules, got %d", len(l1.Rules))
	}
	if l1.Defaults.DNSTTLGraceSec != 300 {
		t.Fatalf("expected default dns_ttl_grace_sec=300, got %d", l1.Defaults.DNSTTLGraceSec)
	}
	if err := l1.VerifyChecksum(); err != nil {
		t.Fatalf("VerifyChecksum failed: %v", err)
	}
}

// 2. env_override generalization (*_HOST / *_URL)
func TestEnvOverrideGeneralization(t *testing.T) {
	ciEnv := []string{
		"PATH=/usr/bin:/bin",
		"DATABASE_URL=postgres://user:pass@db.staging.internal:5432/orders?sslmode=require",
		"REDIS_HOST=redis.staging.internal:6379",
		"UNRELATED_VAR=db.staging.internal",
	}

	if got := lockfile.DetectEnvOverride("db.staging.internal", ciEnv); got != "DATABASE_URL" {
		t.Fatalf("expected DATABASE_URL, got %q", got)
	}
	if got := lockfile.DetectEnvOverride("redis.staging.internal", ciEnv); got != "REDIS_HOST" {
		t.Fatalf("expected REDIS_HOST, got %q", got)
	}
	if got := lockfile.DetectEnvOverride("api.stripe.com", ciEnv); got != "" {
		t.Fatalf("expected empty env_override for unmatched FQDN, got %q", got)
	}

	rule := lockfile.Rule{
		FQDN:        "db.staging.internal",
		EnvOverride: "DATABASE_URL",
		Port:        5432,
		Proto:       "tcp",
	}
	prodEnv := func(k string) string {
		if k == "DATABASE_URL" {
			return "postgres://prod:secret@db.prod.internal:5432/orders"
		}
		return ""
	}
	if eff := lockfile.ResolveEffectiveFQDN(rule, prodEnv); eff != "db.prod.internal" {
		t.Fatalf("expected prod override db.prod.internal, got %q", eff)
	}
}

// 3. 300-second post-TTL DNS grace window (CDN / Cloudflare 60s TTL rotation safety)
func TestDNSTTL300SecondGraceWindow(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	eng := bpfengine.NewMockEngine(clock)
	defer eng.Close()

	stub := dnsstub.New(dnsstub.Options{
		Engine:   eng,
		GraceSec: 300,
		NowFunc:  clock,
	})

	const (
		tgid     uint32 = 4201
		binaryID uint32 = 0xdeadbeef
		ruleID   uint32 = 7
	)
	_ = eng.RegisterExec(tgid, binaryID, "api")
	stub.RegisterBinding(dnsstub.AllowBinding{
		FQDN:     "api.cloudflare-cdn.example",
		BinaryID: binaryID,
		Port:     443,
		Proto:    bpfengine.ProtoNumber("tcp"),
		RuleID:   ruleID,
	})

	cdnIP := netip.MustParseAddr("104.16.132.229")
	inserted := stub.IngestResolution("api.cloudflare-cdn.example", []netip.Addr{cdnIP}, 60)
	if inserted != 1 {
		t.Fatalf("expected 1 exact_allow_map entry inserted, got %d", inserted)
	}

	// At t+60s (DNS TTL expired), connection MUST still succeed due to 300s grace window
	now = now.Add(60 * time.Second)
	allowed, reason, _ := eng.SimulateConnect(tgid, cdnIP, 443, bpfengine.ProtoNumber("tcp"))
	if !allowed || reason != bpfengine.ReasonAllowed {
		t.Fatalf("expected allowed at t+60s (within 300s grace), got allowed=%v reason=%s", allowed, reason)
	}

	// At t+359s (1 second before grace window ends), still allowed
	now = now.Add(299 * time.Second)
	allowed, reason, _ = eng.SimulateConnect(tgid, cdnIP, 443, bpfengine.ProtoNumber("tcp"))
	if !allowed || reason != bpfengine.ReasonAllowed {
		t.Fatalf("expected allowed at t+359s, got allowed=%v reason=%s", allowed, reason)
	}

	// At t+361s (past TTL + 300s grace), connection MUST be denied with ReasonTTLExpired
	now = now.Add(2 * time.Second)
	allowed, reason, _ = eng.SimulateConnect(tgid, cdnIP, 443, bpfengine.ProtoNumber("tcp"))
	if allowed || reason != bpfengine.ReasonTTLExpired {
		t.Fatalf("expected denied with ttl_expired at t+361s, got allowed=%v reason=%s", allowed, reason)
	}
}

// 4. Binary & interpreter script hash spoofing rejection
func TestBinaryAndScriptSpoofingRejection(t *testing.T) {
	tmp := t.TempDir()

	// Create a fake "python3" interpreter binary and two distinct scripts
	interpPath := filepath.Join(tmp, "python3")
	if err := os.WriteFile(interpPath, []byte("#!/bin/sh\necho legit-interpreter\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	legitScript := filepath.Join(tmp, "worker.py")
	if err := os.WriteFile(legitScript, []byte("print('legit')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	spoofScript := filepath.Join(tmp, "exfil.py")
	if err := os.WriteFile(spoofScript, []byte("import urllib; print('exfil')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	symlinkBin := filepath.Join(tmp, "renamed-python3")
	if err := os.Symlink(interpPath, symlinkBin); err != nil {
		t.Fatal(err)
	}

	legitID, err := identity.Inspect(interpPath, legitScript)
	if err != nil {
		t.Fatalf("inspect legit: %v", err)
	}
	spoofID, err := identity.Inspect(symlinkBin, spoofScript)
	if err != nil {
		t.Fatalf("inspect spoof: %v", err)
	}

	// Binary IDs MUST differ because canonical argv[1] script path is hashed into binary_id
	if legitID.BinaryID == spoofID.BinaryID {
		t.Fatalf("expected distinct binary_ids for different scripts, both got %d", legitID.BinaryID)
	}

	// Verify MUST reject the spoofed script
	if err := identity.Verify(legitID.SHA256, legitID.Script, legitID.ScriptSHA256, spoofID); err == nil {
		t.Fatalf("expected identity.Verify to reject spoofed interpreter script")
	}

	// In BPF engine, allowlist bound to legitID.BinaryID MUST deny spoofID.BinaryID
	eng := bpfengine.NewMockEngine(nil)
	defer eng.Close()

	dst := netip.MustParseAddr("54.187.205.235")
	_ = eng.UpsertExactAllow(bpfengine.ExactRuleEntry{
		BinaryID: legitID.BinaryID,
		DstIP:    dst,
		DstPort:  443,
		Proto:    bpfengine.ProtoNumber("tcp"),
		RuleID:   1,
	})
	_ = eng.RegisterExec(1001, legitID.BinaryID, "python3")
	_ = eng.RegisterExec(1002, spoofID.BinaryID, "python3")

	if ok, _, _ := eng.SimulateConnect(1001, dst, 443, 6); !ok {
		t.Fatalf("expected legit worker.py to be allowed")
	}
	if ok, reason, _ := eng.SimulateConnect(1002, dst, 443, 6); ok || reason != bpfengine.ReasonNotAllowlisted {
		t.Fatalf("expected spoofed exfil.py to be denied (not_allowlisted), got ok=%v reason=%s", ok, reason)
	}
}

// 5. Atomic kernel token bucket rate-limiter trip (stopping runaway 5,000 req/min API/NAT loops)
func TestKernelRateLimiterTripAndRefill(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	eng := bpfengine.NewMockEngine(clock)
	defer eng.Close()

	dst := netip.MustParseAddr("52.94.236.248")
	_ = eng.RegisterExec(2001, 777, "worker")
	_ = eng.UpsertExactAllow(bpfengine.ExactRuleEntry{
		BinaryID: 777,
		DstIP:    dst,
		DstPort:  443,
		Proto:    6,
		RuleID:   10,
	})
	// Allow 60 conn/min with burst=5
	_ = eng.SetRateBucket(bpfengine.RateBucketConfig{
		RuleID:        10,
		MaxConnPerMin: 60,
		Burst:         5,
	})

	// First 5 burst connections succeed
	for i := 0; i < 5; i++ {
		ok, reason, _ := eng.SimulateConnect(2001, dst, 443, 6)
		if !ok || reason != bpfengine.ReasonAllowed {
			t.Fatalf("burst conn %d expected allowed, got ok=%v reason=%s", i, ok, reason)
		}
	}

	// 6th immediate connection trips rate limiter
	ok, reason, _ := eng.SimulateConnect(2001, dst, 443, 6)
	if ok || reason != bpfengine.ReasonRateLimited {
		t.Fatalf("expected 6th connection to trip rate_limited, got ok=%v reason=%s", ok, reason)
	}

	// Advance 2 seconds (at 60/min = 1 token/sec -> 2 tokens refilled)
	now = now.Add(2 * time.Second)
	ok, reason, _ = eng.SimulateConnect(2001, dst, 443, 6)
	if !ok || reason != bpfengine.ReasonAllowed {
		t.Fatalf("expected connection after refill to succeed, got ok=%v reason=%s", ok, reason)
	}
}

// 6. Metadata endpoint blocking (169.254.169.254) + NAT Gateway S3/DynamoDB $45/TB warning + PR diff
func TestNATGatewayWarningAndMetadataProtection(t *testing.T) {
	base := lockfile.New(lockfile.LearnedFrom{Command: "./server"})
	base.Rules = []lockfile.Rule{
		{FQDN: "api.stripe.com", Port: 443, Proto: "tcp", BinaryRef: "server"},
	}
	_ = base.Canonicalize()

	candidate := lockfile.New(lockfile.LearnedFrom{Command: "./server"})
	candidate.Rules = []lockfile.Rule{
		{FQDN: "api.stripe.com", Port: 443, Proto: "tcp", BinaryRef: "server"},
		{FQDN: "prod-analytics.s3.us-east-1.amazonaws.com", Port: 443, Proto: "tcp", BinaryRef: "server"},
		{FQDN: "dynamodb.us-east-1.amazonaws.com", Port: 443, Proto: "tcp", BinaryRef: "server"},
	}

	events := []lockfile.AuditCandidate{
		{DstIP: "169.254.169.254", Port: 80, Proto: "tcp", BinaryRef: "server", Reason: "metadata_blocked"},
	}

	rep, err := lockfile.Diff(base, candidate, events)
	if err != nil {
		t.Fatalf("diff failed: %v", err)
	}
	if len(rep.AddedRules) != 2 {
		t.Fatalf("expected 2 added rules, got %d", len(rep.AddedRules))
	}
	if len(rep.NATWarnings) != 2 {
		t.Fatalf("expected 2 NAT Gateway warnings (S3 + DynamoDB), got %d", len(rep.NATWarnings))
	}
	if len(rep.MetadataProbes) != 1 {
		t.Fatalf("expected 1 blocked metadata probe, got %d", len(rep.MetadataProbes))
	}

	prMD := rep.FormatPRComment()
	if !strings.Contains(prMD, "$45/TB") || !strings.Contains(prMD, "169.254.169.254") || !strings.Contains(prMD, "Gateway VPC Endpoint") {
		t.Fatalf("PR diff comment missing expected warnings:\n%s", prMD)
	}

	// Verify Merge NEVER merges 169.254.169.254 metadata probes
	merged, added, err := lockfile.Merge(base, []lockfile.AuditCandidate{
		{DstIP: "169.254.169.254", Port: 80, Proto: "tcp", Reason: "metadata_blocked"},
		{FQDN: "hooks.slack.com", Port: 443, Proto: "tcp", BinaryRef: "server"},
	})
	if err != nil {
		t.Fatalf("merge failed: %v", err)
	}
	if added != 1 {
		t.Fatalf("expected only 1 safe rule merged (metadata excluded), got %d", added)
	}
	for _, r := range merged.Rules {
		if strings.Contains(r.CIDR, "169.254.169.254") || strings.Contains(r.FQDN, "169.254.169.254") {
			t.Fatalf("metadata IP must never be merged into lockfile")
		}
	}
}

// 7. Tier 2 seccomp_unotify supervisor & Tier 3 local_proxy fallback verification
func TestTier2SupervisorAndTier3LocalProxy(t *testing.T) {
	eng := bpfengine.NewMockEngine(nil)
	defer eng.Close()

	lf := lockfile.New(lockfile.LearnedFrom{Command: "./app"})
	lf.Rules = []lockfile.Rule{
		{CIDR: "10.20.0.0/16", Port: 5432, Proto: "tcp"},
		{FQDN: "allowed.example.com", Port: 80, Proto: "tcp"},
	}

	if _, err := rt.Hydrate(lf, eng, nil, bpfengine.ModeEnforce, nil, false); err != nil {
		t.Fatalf("hydrate failed: %v", err)
	}

	sup := supervisor.NewSeccompSupervisor(eng)
	if ok, _, _ := sup.HandleConnectNotification(10, netip.MustParseAddr("10.20.5.9"), 5432, 6); !ok {
		t.Fatalf("expected CIDR 10.20.0.0/16 match to succeed via Tier 2 supervisor")
	}
	if ok, reason, _ := sup.HandleConnectNotification(10, netip.MustParseAddr("169.254.169.254"), 80, 6); ok || reason != bpfengine.ReasonMetadataBlocked {
		t.Fatalf("expected metadata IP blocked via Tier 2 supervisor, got ok=%v reason=%s", ok, reason)
	}

	// Tier 3 local proxy blocks unlisted & metadata hosts with HTTP 403
	lp := proxy.New(lf, bpfengine.ModeEnforce, nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodConnect, "http://169.254.169.254:80", nil)
	req.Host = "169.254.169.254:80"
	lp.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected Tier 3 proxy to return 403 for metadata endpoint, got %d", rec.Code)
	}
}
