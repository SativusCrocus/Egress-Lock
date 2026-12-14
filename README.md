[![Watch Egress Lock in action — one-minute product tour](docs/cover.svg)](https://github.com/SativusCrocus/Egress-Lock/raw/refs/heads/main/web/Egress-Lock.mp4)

**[▶ Watch the 60-second walkthrough](https://github.com/SativusCrocus/Egress-Lock/raw/refs/heads/main/web/Egress-Lock.mp4)** · [Chapter guide and transcript](docs/tour.md) · 1080p MP4

Review outbound network access in Git. Capture destinations, seal a JSON lockfile and flag new endpoints before a change ships.

[Local simulator](#local-simulator) · [Quick start](#quick-start) · [Architecture](#architecture) · [CLI](cmd/egress-lock/main.go) · [Tests](tests/egress_lock_test.go) · [CI](https://github.com/SativusCrocus/Egress-Lock/actions)

> [!WARNING]
> **Experimental runtime.** The CLI can fall back to an in-memory mock if the eBPF object is missing or loading fails. The reported tier describes host capabilities. It does not confirm active enforcement. Keep independent network controls in place.

## Local simulator

After downloading the repository, open [web/index.html](web/index.html) in a browser. Keep the `docs` and `web` folders together. Choose **Watch tour** for chapter playback. No build or account is required.

1. Choose **S3 traffic**, **Metadata probe** or **Clean deploy** to explore a sample.
2. Choose **Edit JSON** to compare your own policies. Audit events augment the baseline. Raw hostname logs use a best-effort parser that defaults to TCP port 443.
3. Filter destinations by host, process or status. Export the full review as JSON. It may contain internal hostnames. Treat it as sensitive.

The browser compares endpoint identities locally. It does not load kernel programs or collect live telemetry. Cost estimates use editable assumptions. The CLI remains the reference for CI decisions.

## Quick start

Use Linux with Go 1.26 or a compatible newer toolchain (CI uses Go 1.27.5) and Make. Compare two synthetic policies without attaching kernel programs.

```sh
git clone https://github.com/SativusCrocus/Egress-Lock.git
cd Egress-Lock
make build
./bin/egress-lock probe --json
./bin/egress-lock diff --lock examples/base.json --candidate examples/candidate.json
```

Expect one added destination, `s3.us-east-1.amazonaws.com:443`, and a routing advisory. A hostname alone cannot establish whether traffic crosses a paid NAT gateway.

### Review a workload

Run a trusted command in an isolated development environment. Learning executes the command and may record arguments or internal hostnames. Review the output before committing it.

```sh
./bin/egress-lock learn -o candidate.json -- ./my-service
./bin/egress-lock seal -i candidate.json
./bin/egress-lock diff --lock egress.lock.json --candidate candidate.json --fail-on-drift
```

Start with a reviewed baseline named `egress.lock.json`. Substitute `--audit-log canary.audit.jsonl` for the candidate to compare observed events. Review proposed additions before using `merge`.

| Finding | Behaviour with `--fail-on-drift` |
| --- | --- |
| New destination or metadata probe in audit events | Non-zero exit |
| Removed destination alone | Report only |
| NAT advisory alone | Report only |
| Changed limits or environment override on the same endpoint | Outside the rule identity comparison |

Rule identity includes the binary reference, normalised hostname, CIDR, protocol and port. Review the raw Git diff for changes to binaries, defaults and limits. A seal is a content digest, not a signature.

## Architecture

![Egress Lock policy review and runtime paths](docs/workflow.svg)

| Stage | Implementation | Boundary |
| --- | --- | --- |
| Capture | [HTTP proxy](internal/proxy) and [DNS stub](internal/dnsstub) | Visibility depends on traffic reaching these listeners. |
| Compile | [Lockfile schema](internal/lockfile/schema.go) | Normalises, deduplicates and sorts rules before hashing. |
| Select | [Host probe](internal/probe) and [CLI](cmd/egress-lock/main.go) | An eBPF attempt requires a suitable host and an explicit `--bpf-elf bpf/egress_lock.o`. |
| Load | [Runtime compiler](internal/runtime) and [engine](internal/bpfengine) | Populates policy state and DNS bindings. |
| Evaluate | [Cgroup hooks](bpf/egress_lock.c) | Connect and UDP send hooks inspect destinations. Validate attachment separately in an isolated Linux environment. |

The [seccomp helper](internal/supervisor) models decisions. The CLI does not install a seccomp notification listener. Proxy mode covers applications that honour proxy settings.

## Development

On Ubuntu, install Clang, LLVM, libbpf development headers, Linux userspace headers and a C compiler alongside Go. Run `make bpf` to compile the kernel object and `make test` for the Go race-enabled suite. Neither step verifies kernel attachment.

The [composite action](action.yml) builds the CLI on Linux and writes a drift report to the job summary. Supply a trusted baseline and either a candidate or audit log. PR comments are opt-in. Use read-only repository permissions for ordinary checks and avoid publishing sensitive destinations in public logs.
