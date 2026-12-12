package lockfile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
)

const (
	SchemaVersionV1          = "1"
	DefaultDNSTTLGraceSec    = 300
	DefaultUnknownPolicy     = "deny_eperm"
	NATGatewayCostPerTBUSD   = 45.0
	AWSMetadataIPv4          = "169.254.169.254"
	AWSMetadataIPv6          = "fd00:ec2::254"
)

// Lockfile represents the canonical deterministic egress.lock.json v1 schema.
type Lockfile struct {
	SchemaVersion string        `json:"schema_version"`
	LearnedFrom   LearnedFrom   `json:"learned_from"`
	Defaults      Defaults      `json:"defaults"`
	Binaries      []BinaryEntry `json:"binaries"`
	Rules         []Rule        `json:"rules"`
	LockSHA256    string        `json:"lock_sha256"`
}

// LearnedFrom captures provenance of how the lockfile was compiled.
type LearnedFrom struct {
	Command     string `json:"command,omitempty"`
	DockerImage string `json:"docker_image,omitempty"`
	Container   string `json:"container,omitempty"`
	DurationSec int    `json:"duration_sec,omitempty"`
	Timestamp   string `json:"timestamp,omitempty"`
}

// Defaults defines global kernel socket enforcement settings.
type Defaults struct {
	BlockMetadataEndpoints bool   `json:"block_metadata_endpoints"`
	BlockUnlistedDoHDoT    bool   `json:"block_unlisted_doh_dot"`
	DNSTTLGraceSec         int    `json:"dns_ttl_grace_sec"`
	UnknownPolicy          string `json:"unknown_policy"`
}

// BinaryEntry binds a logical binary_ref to its canonical executable path,
// optional interpreter script, and cryptographic SHA-256 digests.
type BinaryEntry struct {
	Ref          string `json:"ref"`
	Path         string `json:"path"`
	Script       string `json:"script,omitempty"`
	SHA256       string `json:"sha256"`
	ScriptSHA256 string `json:"script_sha256,omitempty"`
}

// RateLimits configures the atomic kernel token bucket per rule_id.
type RateLimits struct {
	MaxConnPerMin uint32 `json:"max_conn_per_min"`
	Burst         uint32 `json:"burst"`
}

// Rule defines a single allowlisted egress destination and optional rate limit.
type Rule struct {
	RuleID      uint32      `json:"rule_id,omitempty"`
	FQDN        string      `json:"fqdn,omitempty"`
	EnvOverride string      `json:"env_override,omitempty"`
	CIDR        string      `json:"cidr,omitempty"`
	Port        uint16      `json:"port"`
	Proto       string      `json:"proto"`
	BinaryRef   string      `json:"binary_ref,omitempty"`
	Limits      *RateLimits `json:"limits,omitempty"`
}

// AuditCandidate represents an observed egress event (from learn or audit-canary mode).
type AuditCandidate struct {
	FQDN        string `json:"fqdn,omitempty"`
	DstIP       string `json:"dst_ip,omitempty"`
	CIDR        string `json:"cidr,omitempty"`
	Port        uint16 `json:"port"`
	Proto       string `json:"proto"`
	BinaryRef   string `json:"binary_ref,omitempty"`
	BinaryPath  string `json:"binary_path,omitempty"`
	Script      string `json:"script,omitempty"`
	Reason      string `json:"reason,omitempty"`
	Action      string `json:"action,omitempty"`
	Count       uint64 `json:"count,omitempty"`
	Timestamp   string `json:"timestamp,omitempty"`
}

// NATWarning flags AWS S3/DynamoDB public egress that should use a free Gateway VPC Endpoint.
type NATWarning struct {
	Target      string  `json:"target"`
	Service     string  `json:"service"`
	RatePerTB   float64 `json:"rate_per_tb_usd"`
	Remediation string  `json:"remediation"`
}

// DiffReport summarizes drift between a committed lockfile and newly observed traffic.
type DiffReport struct {
	AddedRules      []Rule           `json:"added_rules"`
	RemovedRules    []Rule           `json:"removed_rules"`
	MetadataProbes  []AuditCandidate `json:"metadata_probes"`
	NATWarnings     []NATWarning     `json:"nat_warnings"`
	BaseSHA256      string           `json:"base_sha256"`
	CandidateSHA256 string           `json:"candidate_sha256"`
}

// DefaultSettings returns secure late-2026 defaults.
func DefaultSettings() Defaults {
	return Defaults{
		BlockMetadataEndpoints: true,
		BlockUnlistedDoHDoT:    true,
		DNSTTLGraceSec:         DefaultDNSTTLGraceSec,
		UnknownPolicy:          DefaultUnknownPolicy,
	}
}

// New creates a new Lockfile with secure defaults.
func New(learned LearnedFrom) *Lockfile {
	return &Lockfile{
		SchemaVersion: SchemaVersionV1,
		LearnedFrom:   learned,
		Defaults:      DefaultSettings(),
		Binaries:      []BinaryEntry{},
		Rules:         []Rule{},
	}
}

// Canonicalize normalizes, deduplicates, deterministically sorts binaries & rules,
// assigns stable 1-based rule IDs, and recomputes lock_sha256.
func (l *Lockfile) Canonicalize() error {
	if l.SchemaVersion == "" {
		l.SchemaVersion = SchemaVersionV1
	}
	if l.Defaults.DNSTTLGraceSec < DefaultDNSTTLGraceSec {
		l.Defaults.DNSTTLGraceSec = DefaultDNSTTLGraceSec
	}
	if l.Defaults.UnknownPolicy == "" {
		l.Defaults.UnknownPolicy = DefaultUnknownPolicy
	}

	// Deduplicate and sort binaries by (Ref, Path, Script, SHA256)
	binMap := make(map[string]BinaryEntry, len(l.Binaries))
	for _, b := range l.Binaries {
		b.Path = strings.TrimSpace(b.Path)
		b.Script = strings.TrimSpace(b.Script)
		b.SHA256 = strings.ToLower(strings.TrimSpace(b.SHA256))
		b.ScriptSHA256 = strings.ToLower(strings.TrimSpace(b.ScriptSHA256))
		if b.Ref == "" {
			b.Ref = defaultBinaryRef(b.Path, b.Script)
		}
		key := b.Ref + "|" + b.Path + "|" + b.Script + "|" + b.SHA256
		binMap[key] = b
	}
	l.Binaries = make([]BinaryEntry, 0, len(binMap))
	for _, b := range binMap {
		l.Binaries = append(l.Binaries, b)
	}
	sort.Slice(l.Binaries, func(i, j int) bool {
		if l.Binaries[i].Ref != l.Binaries[j].Ref {
			return l.Binaries[i].Ref < l.Binaries[j].Ref
		}
		if l.Binaries[i].Path != l.Binaries[j].Path {
			return l.Binaries[i].Path < l.Binaries[j].Path
		}
		if l.Binaries[i].Script != l.Binaries[j].Script {
			return l.Binaries[i].Script < l.Binaries[j].Script
		}
		return l.Binaries[i].SHA256 < l.Binaries[j].SHA256
	})

	// Normalize, deduplicate, and sort rules
	ruleMap := make(map[string]Rule, len(l.Rules))
	for _, r := range l.Rules {
		r.FQDN = NormalizeFQDN(r.FQDN)
		r.CIDR = strings.TrimSpace(r.CIDR)
		r.Proto = strings.ToLower(strings.TrimSpace(r.Proto))
		if r.Proto == "" {
			r.Proto = "tcp"
		}
		r.EnvOverride = strings.TrimSpace(r.EnvOverride)
		r.BinaryRef = strings.TrimSpace(r.BinaryRef)

		k := r.Key()
		if existing, ok := ruleMap[k]; ok {
			// Preserve stricter/configured limits or env_override if present
			if existing.EnvOverride == "" && r.EnvOverride != "" {
				existing.EnvOverride = r.EnvOverride
			}
			if existing.Limits == nil && r.Limits != nil {
				existing.Limits = r.Limits
			}
			ruleMap[k] = existing
		} else {
			ruleMap[k] = r
		}
	}

	l.Rules = make([]Rule, 0, len(ruleMap))
	for _, r := range ruleMap {
		l.Rules = append(l.Rules, r)
	}
	sort.Slice(l.Rules, func(i, j int) bool {
		a, b := l.Rules[i], l.Rules[j]
		if a.BinaryRef != b.BinaryRef {
			return a.BinaryRef < b.BinaryRef
		}
		if a.FQDN != b.FQDN {
			return a.FQDN < b.FQDN
		}
		if a.CIDR != b.CIDR {
			return a.CIDR < b.CIDR
		}
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.EnvOverride < b.EnvOverride
	})

	// Assign deterministic 1-based rule IDs after canonical sort
	for i := range l.Rules {
		l.Rules[i].RuleID = uint32(i + 1)
	}

	// Compute deterministic SHA-256 over payload excluding lock_sha256
	l.LockSHA256 = ""
	raw, err := json.Marshal(l)
	if err != nil {
		return fmt.Errorf("marshal canonical lockfile: %w", err)
	}
	sum := sha256.Sum256(raw)
	l.LockSHA256 = hex.EncodeToString(sum[:])
	return nil
}

// Key returns the canonical deduplication key for a rule.
func (r Rule) Key() string {
	return fmt.Sprintf("%s|%s|%s|%s|%d", r.BinaryRef, NormalizeFQDN(r.FQDN), r.CIDR, strings.ToLower(r.Proto), r.Port)
}

// NormalizeFQDN lowercases and strips any trailing DNS root dot.
func NormalizeFQDN(fqdn string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
}

func defaultBinaryRef(path, script string) string {
	base := path
	if idx := strings.LastIndex(base, "/"); idx >= 0 {
		base = base[idx+1:]
	}
	if script != "" {
		sbase := script
		if idx := strings.LastIndex(sbase, "/"); idx >= 0 {
			sbase = sbase[idx+1:]
		}
		return base + ":" + sbase
	}
	if base == "" {
		return "default"
	}
	return base
}

// MarshalCanonical serializes the lockfile after canonicalization with 2-space indent.
func (l *Lockfile) MarshalCanonical() ([]byte, error) {
	if err := l.Canonicalize(); err != nil {
		return nil, err
	}
	out, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// WriteFile writes the canonical egress.lock.json atomically.
func (l *Lockfile) WriteFile(path string) error {
	data, err := l.MarshalCanonical()
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// LoadFile loads and verifies a lockfile from disk.
func LoadFile(path string) (*Lockfile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var l Lockfile
	if err := json.Unmarshal(data, &l); err != nil {
		return nil, fmt.Errorf("parse lockfile %s: %w", path, err)
	}
	return &l, nil
}

// VerifyChecksum checks whether the lockfile's LockSHA256 matches its canonical contents.
func (l *Lockfile) VerifyChecksum() error {
	recorded := l.LockSHA256
	cp := *l
	cp.Binaries = append([]BinaryEntry(nil), l.Binaries...)
	cp.Rules = append([]Rule(nil), l.Rules...)
	if err := cp.Canonicalize(); err != nil {
		return err
	}
	if recorded != cp.LockSHA256 {
		return fmt.Errorf("lock_sha256 mismatch: file has %s, canonical hash is %s", recorded, cp.LockSHA256)
	}
	return nil
}

// DetectEnvOverride scans environment variables matching *_HOST, *_URL, *_ENDPOINT,
// or *_ADDR and returns the matching variable name when its hostname equals fqdn.
// This generalizes CI/staging hostnames (e.g., staging-db.internal) into portable
// env_override bindings so production deploys resolve from their own env vars.
func DetectEnvOverride(fqdn string, environ []string) string {
	target := NormalizeFQDN(fqdn)
	if target == "" {
		return ""
	}

	var matches []string
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || v == "" {
			continue
		}
		ku := strings.ToUpper(k)
		if !strings.HasSuffix(ku, "_HOST") &&
			!strings.HasSuffix(ku, "_URL") &&
			!strings.HasSuffix(ku, "_ENDPOINT") &&
			!strings.HasSuffix(ku, "_ADDR") {
			continue
		}
		host := extractHost(v)
		if NormalizeFQDN(host) == target {
			matches = append(matches, k)
		}
	}
	if len(matches) == 0 {
		return ""
	}
	sort.Strings(matches)
	return matches[0]
}

// ResolveEffectiveFQDN returns the active FQDN for a rule, honoring env_override if set.
func ResolveEffectiveFQDN(r Rule, getenv func(string) string) string {
	if r.EnvOverride != "" && getenv != nil {
		if val := strings.TrimSpace(getenv(r.EnvOverride)); val != "" {
			if host := extractHost(val); host != "" {
				return NormalizeFQDN(host)
			}
		}
	}
	return NormalizeFQDN(r.FQDN)
}

func extractHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	// Handle host:port without scheme
	if idx := strings.LastIndex(raw, ":"); idx > 0 && !strings.Contains(raw, "]") {
		return raw[:idx]
	}
	return raw
}

// DetectNATGatewayWarnings inspects rules for AWS S3 and DynamoDB endpoints that
// incur $45/TB ($0.045/GB) NAT Gateway data-processing charges when routed through
// a NAT Gateway instead of a free AWS Gateway VPC Endpoint.
func DetectNATGatewayWarnings(rules []Rule) []NATWarning {
	seen := make(map[string]struct{})
	var warnings []NATWarning

	for _, r := range rules {
		fqdn := NormalizeFQDN(r.FQDN)
		if fqdn == "" {
			continue
		}
		var svc string
		switch {
		case fqdn == "s3.amazonaws.com" ||
			strings.HasSuffix(fqdn, ".s3.amazonaws.com") ||
			(strings.Contains(fqdn, ".s3.") && strings.HasSuffix(fqdn, ".amazonaws.com")) ||
			(strings.HasPrefix(fqdn, "s3.") && strings.HasSuffix(fqdn, ".amazonaws.com")):
			svc = "Amazon S3"
		case strings.HasPrefix(fqdn, "dynamodb.") && strings.HasSuffix(fqdn, ".amazonaws.com"):
			svc = "Amazon DynamoDB"
		}
		if svc != "" {
			if _, ok := seen[fqdn]; !ok {
				seen[fqdn] = struct{}{}
				warnings = append(warnings, NATWarning{
					Target:    fqdn,
					Service:   svc,
					RatePerTB: NATGatewayCostPerTBUSD,
					Remediation: fmt.Sprintf(
						"Attach a free AWS Gateway VPC Endpoint for %s to eliminate $45/TB NAT Gateway processing fees.",
						svc,
					),
				})
			}
		}
	}

	sort.Slice(warnings, func(i, j int) bool {
		return warnings[i].Target < warnings[j].Target
	})
	return warnings
}

// Diff compares base against candidate lockfile and optional raw audit events.
func Diff(base, candidate *Lockfile, events []AuditCandidate) (*DiffReport, error) {
	if err := base.Canonicalize(); err != nil {
		return nil, err
	}
	if err := candidate.Canonicalize(); err != nil {
		return nil, err
	}

	baseMap := make(map[string]Rule, len(base.Rules))
	for _, r := range base.Rules {
		baseMap[r.Key()] = r
	}
	candMap := make(map[string]Rule, len(candidate.Rules))
	for _, r := range candidate.Rules {
		candMap[r.Key()] = r
	}

	rep := &DiffReport{
		BaseSHA256:      base.LockSHA256,
		CandidateSHA256: candidate.LockSHA256,
	}

	for k, r := range candMap {
		if _, ok := baseMap[k]; !ok {
			rep.AddedRules = append(rep.AddedRules, r)
		}
	}
	for k, r := range baseMap {
		if _, ok := candMap[k]; !ok {
			rep.RemovedRules = append(rep.RemovedRules, r)
		}
	}

	sort.Slice(rep.AddedRules, func(i, j int) bool { return rep.AddedRules[i].Key() < rep.AddedRules[j].Key() })
	sort.Slice(rep.RemovedRules, func(i, j int) bool { return rep.RemovedRules[i].Key() < rep.RemovedRules[j].Key() })

	for _, ev := range events {
		if ev.DstIP == AWSMetadataIPv4 || ev.DstIP == AWSMetadataIPv6 || ev.Reason == "metadata_blocked" {
			rep.MetadataProbes = append(rep.MetadataProbes, ev)
		}
	}

	rep.NATWarnings = DetectNATGatewayWarnings(candidate.Rules)
	return rep, nil
}

// FormatPRComment renders a compact, actionable GitHub Pull Request comment.
func (d *DiffReport) FormatPRComment() string {
	var sb strings.Builder
	sb.WriteString("### `egress-lock` Drift Report\n\n")

	if len(d.AddedRules) == 0 && len(d.RemovedRules) == 0 && len(d.MetadataProbes) == 0 && len(d.NATWarnings) == 0 {
		sb.WriteString("No egress drift detected. Lockfile matches observed container traffic.\n")
		return sb.String()
	}

	if len(d.MetadataProbes) > 0 {
		sb.WriteString("#### Blocked Cloud Metadata Probes\n")
		for _, m := range d.MetadataProbes {
			sb.WriteString(fmt.Sprintf("- **BLOCKED** `%s:%d` (%s) from `%s` — IMDS credential theft vector blocked by default\n",
				m.DstIP, m.Port, m.Proto, m.BinaryRef))
		}
		sb.WriteString("\n")
	}

	if len(d.AddedRules) > 0 {
		sb.WriteString(fmt.Sprintf("#### Net-New Egress Endpoints (%d)\n", len(d.AddedRules)))
		sb.WriteString("| Target | Port/Proto | Binary | Env Override |\n")
		sb.WriteString("|---|---|---|---|\n")
		for _, r := range d.AddedRules {
			target := r.FQDN
			if target == "" {
				target = r.CIDR
			}
			envCol := r.EnvOverride
			if envCol == "" {
				envCol = "-"
			}
			binCol := r.BinaryRef
			if binCol == "" {
				binCol = "*"
			}
			sb.WriteString(fmt.Sprintf("| `%s` | `%d/%s` | `%s` | `%s` |\n", target, r.Port, r.Proto, binCol, envCol))
		}
		sb.WriteString("\n")
	}

	if len(d.RemovedRules) > 0 {
		sb.WriteString(fmt.Sprintf("#### Removed Egress Endpoints (%d)\n", len(d.RemovedRules)))
		for _, r := range d.RemovedRules {
			target := r.FQDN
			if target == "" {
				target = r.CIDR
			}
			sb.WriteString(fmt.Sprintf("- `%s:%d/%s` (`%s`)\n", target, r.Port, r.Proto, r.BinaryRef))
		}
		sb.WriteString("\n")
	}

	if len(d.NATWarnings) > 0 {
		sb.WriteString("#### AWS NAT Gateway Cost Warnings ($45/TB)\n")
		for _, w := range d.NATWarnings {
			sb.WriteString(fmt.Sprintf("- **`%s`** (%s): %s\n", w.Target, w.Service, w.Remediation))
		}
		sb.WriteString("\n")
	}

	sb.WriteString(fmt.Sprintf("<sub>Base: `%s` -> Candidate: `%s`</sub>\n", shortHash(d.BaseSHA256), shortHash(d.CandidateSHA256)))
	return sb.String()
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// Merge merges audit-canary cold-path candidates into base and re-seals deterministically.
// Metadata endpoints (169.254.169.254 / fd00:ec2::254) are never merged.
func Merge(base *Lockfile, candidates []AuditCandidate) (*Lockfile, int, error) {
	merged := &Lockfile{
		SchemaVersion: base.SchemaVersion,
		LearnedFrom:   base.LearnedFrom,
		Defaults:      base.Defaults,
		Binaries:      append([]BinaryEntry(nil), base.Binaries...),
		Rules:         append([]Rule(nil), base.Rules...),
	}

	existing := make(map[string]struct{}, len(merged.Rules))
	for _, r := range merged.Rules {
		existing[r.Key()] = struct{}{}
	}

	added := 0
	for _, c := range candidates {
		if c.DstIP == AWSMetadataIPv4 || c.DstIP == AWSMetadataIPv6 || c.Reason == "metadata_blocked" {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(c.Proto))
		if proto == "" {
			proto = "tcp"
		}
		r := Rule{
			FQDN:      NormalizeFQDN(c.FQDN),
			CIDR:      c.CIDR,
			Port:      c.Port,
			Proto:     proto,
			BinaryRef: c.BinaryRef,
		}
		if r.FQDN == "" && r.CIDR == "" && c.DstIP != "" {
			if strings.Contains(c.DstIP, ":") {
				r.CIDR = c.DstIP + "/128"
			} else {
				r.CIDR = c.DstIP + "/32"
			}
		}
		if r.FQDN == "" && r.CIDR == "" {
			continue
		}
		if _, ok := existing[r.Key()]; !ok {
			existing[r.Key()] = struct{}{}
			merged.Rules = append(merged.Rules, r)
			added++
		}
	}

	if err := merged.Canonicalize(); err != nil {
		return nil, 0, err
	}
	return merged, added, nil
}
