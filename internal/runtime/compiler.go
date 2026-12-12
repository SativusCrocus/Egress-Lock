package runtime

import (
	"fmt"
	"net"
	"net/netip"
	"os"

	"github.com/egress-lock/egress-lock/internal/bpfengine"
	"github.com/egress-lock/egress-lock/internal/dnsstub"
	"github.com/egress-lock/egress-lock/internal/identity"
	"github.com/egress-lock/egress-lock/internal/lockfile"
)

// CompileSummary reports how many rules and maps were hydrated into the BPF engine.
type CompileSummary struct {
	BinariesVerified int
	ExactRulesLoaded int
	CIDRRulesLoaded  int
	RateBucketsSet   int
	DNSBindingsSet   int
}

// Hydrate compiles a canonical Lockfile into the target BPF Engine and DNS Stub:
//   - Resolves env_override variables (e.g. DATABASE_URL -> prod DB host)
//   - Inspects and verifies local binary & interpreter script SHA-256 hashes
//   - Populates cidr_allow_map, rate_bucket_map, and dnsstub FQDN bindings
//   - Pre-resolves allowlisted FQDNs when preResolveDNS is true
func Hydrate(lf *lockfile.Lockfile, eng bpfengine.Engine, stub *dnsstub.Stub, mode bpfengine.Mode, getenv func(string) string, preResolveDNS bool) (*CompileSummary, error) {
	if err := lf.Canonicalize(); err != nil {
		return nil, err
	}
	if getenv == nil {
		getenv = os.Getenv
	}

	cfg := bpfengine.Config{
		Mode:                mode,
		BlockMetadata:       lf.Defaults.BlockMetadataEndpoints,
		BlockUnlistedDoHDoT: lf.Defaults.BlockUnlistedDoHDoT,
		DNSStubPort:         5353,
		DNSRedirectEnabled:  stub != nil,
		EmitAllowedEvents:   mode == bpfengine.ModeLearn,
	}
	if err := eng.SetConfig(cfg); err != nil {
		return nil, fmt.Errorf("apply BPF config: %w", err)
	}

	summary := &CompileSummary{}

	// Map binary_ref -> 4-byte kernel binary_id (0 = wildcard if binary is absent on host)
	binRefToID := make(map[string]uint32, len(lf.Binaries))
	for _, b := range lf.Binaries {
		if b.Path == "" {
			continue
		}
		if _, err := os.Stat(b.Path); err == nil {
			procID, err := identity.Inspect(b.Path, b.Script)
			if err != nil {
				return nil, fmt.Errorf("inspect binary %q: %w", b.Path, err)
			}
			if err := identity.Verify(b.SHA256, b.Script, b.ScriptSHA256, procID); err != nil {
				return nil, fmt.Errorf("verify binary %q: %w", b.Ref, err)
			}
			binRefToID[b.Ref] = procID.BinaryID
			summary.BinariesVerified++
		}
	}

	for _, r := range lf.Rules {
		binID := binRefToID[r.BinaryRef]
		proto := bpfengine.ProtoNumber(r.Proto)

		if r.Limits != nil && r.Limits.MaxConnPerMin > 0 {
			if err := eng.SetRateBucket(bpfengine.RateBucketConfig{
				RuleID:        r.RuleID,
				MaxConnPerMin: r.Limits.MaxConnPerMin,
				Burst:         r.Limits.Burst,
			}); err != nil {
				return nil, fmt.Errorf("set rate bucket rule %d: %w", r.RuleID, err)
			}
			summary.RateBucketsSet++
		}

		if r.CIDR != "" {
			pfx, err := netip.ParsePrefix(r.CIDR)
			if err != nil {
				return nil, fmt.Errorf("parse CIDR %q on rule %d: %w", r.CIDR, r.RuleID, err)
			}
			if pfx.IsSingleIP() {
				if err := eng.UpsertExactAllow(bpfengine.ExactRuleEntry{
					BinaryID: binID,
					DstIP:    pfx.Addr().Unmap(),
					DstPort:  r.Port,
					Proto:    proto,
					RuleID:   r.RuleID,
				}); err != nil {
					return nil, err
				}
				summary.ExactRulesLoaded++
			} else {
				if err := eng.UpsertCIDRAllow(bpfengine.CIDRRuleEntry{
					BinaryID: binID,
					Prefix:   pfx,
					DstPort:  r.Port,
					Proto:    proto,
					RuleID:   r.RuleID,
				}); err != nil {
					return nil, err
				}
				summary.CIDRRulesLoaded++
			}
		}

		effFQDN := lockfile.ResolveEffectiveFQDN(r, getenv)
		if effFQDN != "" && stub != nil {
			stub.RegisterBinding(dnsstub.AllowBinding{
				FQDN:     effFQDN,
				BinaryID: binID,
				Port:     r.Port,
				Proto:    proto,
				RuleID:   r.RuleID,
			})
			summary.DNSBindingsSet++

			if preResolveDNS {
				if ips, err := net.LookupIP(effFQDN); err == nil {
					var addrs []netip.Addr
					for _, ip := range ips {
						if a, ok := netip.AddrFromSlice(ip); ok {
							addrs = append(addrs, a.Unmap())
						}
					}
					if len(addrs) > 0 {
						summary.ExactRulesLoaded += stub.IngestResolution(effFQDN, addrs, 60)
					}
				}
			}
		}
	}

	return summary, nil
}
