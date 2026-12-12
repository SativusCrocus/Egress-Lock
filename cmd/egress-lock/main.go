package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/egress-lock/egress-lock/internal/bpfengine"
	"github.com/egress-lock/egress-lock/internal/dnsstub"
	"github.com/egress-lock/egress-lock/internal/identity"
	"github.com/egress-lock/egress-lock/internal/lockfile"
	"github.com/egress-lock/egress-lock/internal/probe"
	"github.com/egress-lock/egress-lock/internal/proxy"
	rt "github.com/egress-lock/egress-lock/internal/runtime"
	"github.com/spf13/cobra"
)

const version = "1.0.0"

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "egress-lock: %v\n", err)
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:     "egress-lock",
		Short:   "Single-binary container egress lockfile compiler and CO-RE eBPF socket enforcer",
		Version: version,
		SilenceUsage: true,
	}

	root.AddCommand(
		newProbeCmd(),
		newLearnCmd(),
		newSealCmd(),
		newDiffCmd(),
		newMergeCmd(),
		newRunCmd(),
	)
	return root
}

func newProbeCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "probe",
		Short: "Probe Linux kernel capabilities and select enforcement tier (cgroup_ebpf / seccomp_unotify / local_proxy)",
		RunE: func(cmd *cobra.Command, args []string) error {
			caps := probe.Detect()
			if asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(caps)
			}
			fmt.Printf("Selected Tier : %s\n", caps.SelectedTier)
			fmt.Printf("OS / Arch     : %s/%s\n", caps.OS, caps.Arch)
			fmt.Printf("Cgroup v2     : %v (%s)\n", caps.HasCgroupV2, caps.CgroupPath)
			fmt.Printf("CAP_BPF       : %v\n", caps.HasCapBPF)
			fmt.Printf("CAP_NET_ADMIN : %v\n", caps.HasCapNetAdmin)
			fmt.Printf("seccomp_unot  : %v\n", caps.HasSeccompUnot)
			fmt.Printf("Uses BPF LSM  : %v (disabled by late-2026 portability rule)\n", caps.UsesBPFLSM)
			fmt.Printf("Reason        : %s\n", caps.Reason)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "output capability report as JSON")
	return cmd
}

func newLearnCmd() *cobra.Command {
	var (
		outputPath  string
		dockerName  string
		durationSec int
		bpfELFPath  string
		dnsListen   string
	)
	cmd := &cobra.Command{
		Use:   "learn [flags] -- <command> [args...]",
		Short: "Observe container or command egress for up to 60s, auto-bind *_HOST/*_URL env_overrides, and emit egress.lock.json",
		RunE: func(cmd *cobra.Command, args []string) error {
			if dockerName == "" && len(args) == 0 {
				return errors.New("specify either --docker <container> or a command after --")
			}

			ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer cancel()
			if durationSec > 0 {
				var tCancel context.CancelFunc
				ctx, tCancel = context.WithTimeout(ctx, time.Duration(durationSec)*time.Second)
				defer tCancel()
			}

			caps := probe.Detect()
			learnedFrom := lockfile.LearnedFrom{
				DurationSec: durationSec,
				Timestamp:   time.Now().UTC().Format(time.RFC3339),
			}
			if dockerName != "" {
				learnedFrom.Container = dockerName
			} else {
				learnedFrom.Command = strings.Join(args, " ")
			}

			lf := lockfile.New(learnedFrom)
			eng := selectEngine(caps, bpfELFPath)
			defer eng.Close()

			stub := dnsstub.New(dnsstub.Options{
				Engine:    eng,
				GraceSec:  lockfile.DefaultDNSTTLGraceSec,
				LearnMode: true,
			})
			_ = stub.Start(ctx, dnsListen)
			defer stub.Close()

			lp := proxy.New(nil, bpfengine.ModeLearn, os.Getenv)
			proxyURL, err := lp.Start(ctx, "127.0.0.1:0")
			if err != nil {
				return fmt.Errorf("start learn proxy: %w", err)
			}
			defer lp.Close()

			if dockerName != "" {
				// Observe docker container by inspecting running container logs/process or waiting for duration
				inspectCmd := exec.CommandContext(ctx, "docker", "inspect", "--format", "{{.Config.Image}}", dockerName)
				if out, err := inspectCmd.Output(); err == nil {
					lf.LearnedFrom.DockerImage = strings.TrimSpace(string(out))
				}
				fmt.Fprintf(os.Stderr, "[egress-lock learn] tier=%s observing container=%s for %ds...\n",
					caps.SelectedTier, dockerName, durationSec)
				<-ctx.Done()
			} else {
				// Inspect primary command binary (+ interpreter script)
				if resolvedPath, err := exec.LookPath(args[0]); err == nil {
					scriptArg := ""
					if len(args) > 1 && identity.IsInterpreter(resolvedPath) {
						scriptArg = args[1]
					}
					if pid, err := identity.Inspect(resolvedPath, scriptArg); err == nil {
						lf.Binaries = append(lf.Binaries, lockfile.BinaryEntry{
							Path:         pid.RealPath,
							Script:       pid.Script,
							SHA256:       pid.SHA256,
							ScriptSHA256: pid.ScriptSHA256,
						})
					}
				}

				sub := exec.CommandContext(ctx, args[0], args[1:]...)
				sub.Stdout = os.Stdout
				sub.Stderr = os.Stderr
				sub.Stdin = os.Stdin
				sub.Env = append(os.Environ(),
					"HTTP_PROXY="+proxyURL,
					"HTTPS_PROXY="+proxyURL,
					"http_proxy="+proxyURL,
					"https_proxy="+proxyURL,
				)
				fmt.Fprintf(os.Stderr, "[egress-lock learn] tier=%s proxy=%s running: %s\n",
					caps.SelectedTier, proxyURL, strings.Join(args, " "))
				if runErr := sub.Run(); runErr != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
					fmt.Fprintf(os.Stderr, "[egress-lock learn] command exited with: %v\n", runErr)
				}
			}

			// Harvest learned endpoints from proxy & DNS stub
			env := os.Environ()
			binRef := ""
			if len(lf.Binaries) > 0 {
				binRef = lf.Binaries[0].Ref
			}
			for _, obs := range lp.Observed() {
				if obs.Reason == "metadata_blocked" {
					continue
				}
				lf.Rules = append(lf.Rules, lockfile.Rule{
					FQDN:        obs.FQDN,
					EnvOverride: lockfile.DetectEnvOverride(obs.FQDN, env),
					Port:        obs.Port,
					Proto:       obs.Proto,
					BinaryRef:   binRef,
				})
			}
			for _, rec := range stub.LearnedMappings() {
				lf.Rules = append(lf.Rules, lockfile.Rule{
					FQDN:        rec.FQDN,
					EnvOverride: lockfile.DetectEnvOverride(rec.FQDN, env),
					Port:        443,
					Proto:       "tcp",
					BinaryRef:   binRef,
				})
			}

			if err := lf.WriteFile(outputPath); err != nil {
				return fmt.Errorf("write lockfile %s: %w", outputPath, err)
			}

			fmt.Fprintf(os.Stderr, "[egress-lock learn] wrote %s (%d rules, lock_sha256=%s)\n",
				outputPath, len(lf.Rules), lf.LockSHA256[:12])

			// Surface AWS NAT Gateway S3/DynamoDB VPC Endpoint cost warnings immediately
			for _, w := range lockfile.DetectNATGatewayWarnings(lf.Rules) {
				fmt.Fprintf(os.Stderr, "[NAT WARNING $45/TB] %s (%s): %s\n", w.Target, w.Service, w.Remediation)
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&outputPath, "output", "o", "egress.lock.json", "output path for sealed lockfile")
	cmd.Flags().StringVar(&dockerName, "docker", "", "running Docker container name or ID to observe")
	cmd.Flags().IntVar(&durationSec, "duration", 60, "maximum capture duration in seconds (default 60s)")
	cmd.Flags().StringVar(&bpfELFPath, "bpf-elf", "", "optional path to compiled egress_lock.o CO-RE ELF")
	cmd.Flags().StringVar(&dnsListen, "dns-listen", dnsstub.DefaultListenAddrV4, "embedded DNS stub listen address")
	return cmd
}

func newSealCmd() *cobra.Command {
	var (
		inputPath  string
		outputPath string
	)
	cmd := &cobra.Command{
		Use:   "seal",
		Short: "Canonically sort, deduplicate, and deterministically seal egress.lock.json with lock_sha256",
		RunE: func(cmd *cobra.Command, args []string) error {
			lf, err := lockfile.LoadFile(inputPath)
			if err != nil {
				return err
			}
			if outputPath == "" {
				outputPath = inputPath
			}
			if err := lf.WriteFile(outputPath); err != nil {
				return err
			}
			fmt.Printf("Sealed %s (%d binaries, %d rules, lock_sha256=%s)\n",
				outputPath, len(lf.Binaries), len(lf.Rules), lf.LockSHA256)
			return nil
		},
	}
	cmd.Flags().StringVarP(&inputPath, "input", "i", "egress.lock.json", "input lockfile path")
	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "output lockfile path (defaults to in-place)")
	return cmd
}

func newDiffCmd() *cobra.Command {
	var (
		lockPath      string
		candidatePath string
		auditLogPath  string
		format        string
		failOnDrift   bool
	)
	cmd := &cobra.Command{
		Use:   "diff",
		Short: "Compare observed egress or a candidate lockfile against egress.lock.json and format PR diff comments",
		RunE: func(cmd *cobra.Command, args []string) error {
			base, err := lockfile.LoadFile(lockPath)
			if err != nil {
				return err
			}

			var candidate *lockfile.Lockfile
			if candidatePath != "" {
				candidate, err = lockfile.LoadFile(candidatePath)
				if err != nil {
					return err
				}
			} else {
				candidate = &lockfile.Lockfile{
					SchemaVersion: base.SchemaVersion,
					LearnedFrom:   base.LearnedFrom,
					Defaults:      base.Defaults,
					Binaries:      append([]lockfile.BinaryEntry(nil), base.Binaries...),
					Rules:         append([]lockfile.Rule(nil), base.Rules...),
				}
			}

			var events []lockfile.AuditCandidate
			if auditLogPath != "" {
				events, err = readAuditLog(auditLogPath)
				if err != nil {
					return err
				}
				candidate, _, err = lockfile.Merge(candidate, events)
				if err != nil {
					return err
				}
			}

			rep, err := lockfile.Diff(base, candidate, events)
			if err != nil {
				return err
			}

			if format == "json" {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				if err := enc.Encode(rep); err != nil {
					return err
				}
			} else {
				fmt.Print(rep.FormatPRComment())
			}

			if failOnDrift && (len(rep.AddedRules) > 0 || len(rep.MetadataProbes) > 0) {
				return fmt.Errorf("egress drift detected (%d added rules, %d metadata probes)",
					len(rep.AddedRules), len(rep.MetadataProbes))
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&lockPath, "lock", "egress.lock.json", "committed baseline lockfile path")
	cmd.Flags().StringVar(&candidatePath, "candidate", "", "candidate lockfile path to compare")
	cmd.Flags().StringVar(&auditLogPath, "audit-log", "", "JSONL audit-canary event log to diff against lockfile")
	cmd.Flags().StringVar(&format, "format", "markdown", "output format: markdown or json")
	cmd.Flags().BoolVar(&failOnDrift, "fail-on-drift", false, "exit non-zero if net-new endpoints or metadata probes are detected")
	return cmd
}

func newMergeCmd() *cobra.Command {
	var (
		lockPath     string
		auditLogPath string
		outputPath   string
	)
	cmd := &cobra.Command{
		Use:   "merge",
		Short: "Merge audit-canary cold-path candidates into egress.lock.json and re-seal deterministically",
		RunE: func(cmd *cobra.Command, args []string) error {
			if auditLogPath == "" {
				return errors.New("--audit-log is required")
			}
			base, err := lockfile.LoadFile(lockPath)
			if err != nil {
				return err
			}
			candidates, err := readAuditLog(auditLogPath)
			if err != nil {
				return err
			}
			merged, added, err := lockfile.Merge(base, candidates)
			if err != nil {
				return err
			}
			if outputPath == "" {
				outputPath = lockPath
			}
			if err := merged.WriteFile(outputPath); err != nil {
				return err
			}
			fmt.Printf("Merged %d cold-path rule(s) into %s (total=%d, lock_sha256=%s)\n",
				added, outputPath, len(merged.Rules), merged.LockSHA256)
			return nil
		},
	}
	cmd.Flags().StringVar(&lockPath, "lock", "egress.lock.json", "baseline egress.lock.json path")
	cmd.Flags().StringVar(&auditLogPath, "audit-log", "", "audit-canary JSONL log path")
	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "output path (defaults to --lock in-place)")
	return cmd
}

func newRunCmd() *cobra.Command {
	var (
		lockPath     string
		modeStr      string
		auditLogPath string
		bpfELFPath   string
		dnsListen    string
		preResolve   bool
	)
	cmd := &cobra.Command{
		Use:   "run --lock egress.lock.json [--mode enforce|audit-canary] -- <command> [args...]",
		Short: "Enforce or audit-canary egress.lock.json against a workload using Tier 1/2/3 auto-probing",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return errors.New("specify a command to run after --")
			}
			lf, err := lockfile.LoadFile(lockPath)
			if err != nil {
				return err
			}

			var mode bpfengine.Mode
			switch strings.ToLower(modeStr) {
			case "enforce":
				mode = bpfengine.ModeEnforce
			case "audit-canary", "audit":
				mode = bpfengine.ModeAuditCanary
			default:
				return fmt.Errorf("invalid --mode %q (expected enforce or audit-canary)", modeStr)
			}

			ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer cancel()

			caps := probe.Detect()
			eng := selectEngine(caps, bpfELFPath)
			defer eng.Close()

			stub := dnsstub.New(dnsstub.Options{
				Engine:    eng,
				GraceSec:  lf.Defaults.DNSTTLGraceSec,
				LearnMode: false,
			})
			_ = stub.Start(ctx, dnsListen)
			defer stub.Close()

			summary, err := rt.Hydrate(lf, eng, stub, mode, os.Getenv, preResolve)
			if err != nil {
				return fmt.Errorf("hydrate lockfile: %w", err)
			}

			lp := proxy.New(lf, mode, os.Getenv)
			proxyURL, err := lp.Start(ctx, "127.0.0.1:0")
			if err != nil {
				return fmt.Errorf("start fallback proxy: %w", err)
			}
			defer lp.Close()

			fmt.Fprintf(os.Stderr, "[egress-lock run] tier=%s mode=%s binaries=%d cidr=%d dns_bindings=%d buckets=%d\n",
				caps.SelectedTier, modeStr, summary.BinariesVerified, summary.CIDRRulesLoaded, summary.DNSBindingsSet, summary.RateBucketsSet)

			sub := exec.CommandContext(ctx, args[0], args[1:]...)
			sub.Stdout = os.Stdout
			sub.Stderr = os.Stderr
			sub.Stdin = os.Stdin
			if caps.SelectedTier == probe.TierLocalProxy {
				sub.Env = append(os.Environ(),
					"HTTP_PROXY="+proxyURL,
					"HTTPS_PROXY="+proxyURL,
					"http_proxy="+proxyURL,
					"https_proxy="+proxyURL,
				)
			}

			runErr := sub.Run()

			if auditLogPath != "" {
				if err := writeAuditLog(auditLogPath, lp.Observed()); err != nil {
					fmt.Fprintf(os.Stderr, "[egress-lock run] failed writing audit log: %v\n", err)
				}
			}
			return runErr
		},
	}

	cmd.Flags().StringVar(&lockPath, "lock", "egress.lock.json", "path to egress.lock.json")
	cmd.Flags().StringVar(&modeStr, "mode", "enforce", "enforcement mode: enforce or audit-canary")
	cmd.Flags().StringVar(&auditLogPath, "audit-log", "", "optional JSONL path to write audit-canary candidates")
	cmd.Flags().StringVar(&bpfELFPath, "bpf-elf", "", "optional path to compiled egress_lock.o CO-RE ELF")
	cmd.Flags().StringVar(&dnsListen, "dns-listen", dnsstub.DefaultListenAddrV4, "embedded DNS stub listen address")
	cmd.Flags().BoolVar(&preResolve, "pre-resolve", true, "pre-resolve allowlisted FQDNs into exact_allow_map at startup")
	return cmd
}

func selectEngine(caps probe.Capabilities, elfPath string) bpfengine.Engine {
	if caps.SelectedTier == probe.TierCgroupEBPF && elfPath != "" {
		if eng, err := bpfengine.LoadLinuxEngine(elfPath, caps.CgroupPath); err == nil {
			return eng
		}
	}
	return bpfengine.NewMockEngine(nil)
}

func readAuditLog(path string) ([]lockfile.AuditCandidate, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []lockfile.AuditCandidate
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var c lockfile.AuditCandidate
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			return nil, fmt.Errorf("parse audit log line: %w", err)
		}
		out = append(out, c)
	}
	return out, sc.Err()
}

func writeAuditLog(path string, items []lockfile.AuditCandidate) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	for _, it := range items {
		b, err := json.Marshal(it)
		if err != nil {
			return err
		}
		if _, err := f.Write(append(b, '\n')); err != nil {
			return err
		}
	}
	return nil
}
