// SPDX-License-Identifier: Apache-2.0
// egress-lock: Shared kernel/userspace ABI definitions for CO-RE eBPF programs.
// Strictly uses mainline BPF_PROG_TYPE_CGROUP_SOCK_ADDR + raw_tracepoint/sched_process_exec.
// Zero BPF_PROG_TYPE_LSM usage for universal Linux 5.10+ / AL2023 / GitHub Actions portability.

#ifndef __EGRESS_LOCK_H__
#define __EGRESS_LOCK_H__

#ifndef __BPF__
#include <stdint.h>
typedef uint8_t  __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;
#endif

// Operating modes
#define EGRESS_MODE_ENFORCE      0
#define EGRESS_MODE_AUDIT_CANARY 1
#define EGRESS_MODE_LEARN        2

// Event actions
#define ACTION_ALLOW 0
#define ACTION_DENY  1
#define ACTION_AUDIT 2

// Event reason codes
#define REASON_ALLOWED          0
#define REASON_NOT_ALLOWLISTED  1
#define REASON_METADATA_BLOCKED 2
#define REASON_DOH_DOT_BLOCKED  3
#define REASON_RATE_LIMITED     4
#define REASON_DNS_REDIRECTED   5
#define REASON_TTL_EXPIRED      6

// Address families (POSIX AF_INET / AF_INET6)
#define EGRESS_AF_INET  2
#define EGRESS_AF_INET6 10

// Protocols
#define EGRESS_PROTO_TCP 6
#define EGRESS_PROTO_UDP 17

// Default embedded DNS stub port (127.0.0.1:5353 / [::1]:5353)
#define EGRESS_DEFAULT_DNS_PORT 5353

// Global runtime configuration stored in config_map[0]
struct egress_config {
	__u32 mode;                   // EGRESS_MODE_*
	__u32 block_metadata;         // 1 = block 169.254.169.254 & fd00:ec2::254
	__u32 block_unlisted_doh_dot; // 1 = flag/block unlisted port 853 / DoH
	__u32 dns_stub_port;          // host byte order, default 5353
	__u32 dns_redirect_enabled;   // 1 = rewrite port 53 to local DNS stub
	__u32 emit_allowed_events;    // 1 = emit allowed events (used in learn mode)
};

// Populated by raw_tracepoint/sched_process_exec keyed by tgid (PID)
struct exec_identity {
	__u32 binary_id; // 4-byte FNV-1a digest of (dev, inode, ctime, canonical argv[1])
	__u32 flags;     // bit 0 = interpreter with script
	__u64 dev;
	__u64 inode;
	__u64 ctime_ns;
	char comm[16];
	char script_prefix[64];
};

// Key for exact_allow_map (O(1) hash lookup, ~140 ns)
struct exact_key {
	__u32 binary_id;  // 0 = wildcard binary match, else specific binary_id
	__u8  family;     // EGRESS_AF_INET or EGRESS_AF_INET6
	__u8  proto;      // EGRESS_PROTO_TCP or EGRESS_PROTO_UDP (0 = any)
	__u16 dst_port;   // host byte order (0 = any)
	__u8  dst_ip[16]; // IPv4 in bytes [0..3] (zero-padded), IPv6 in [0..15]
};

// Key for cidr_allow_map (BPF_MAP_TYPE_LPM_TRIE, ~680 ns fallback)
// prefixlen counts bits starting at binary_id:
//   fixed header = 32 (binary_id) + 8 (family) + 8 (proto) + 16 (dst_port) = 64 bits
//   + IPv4 prefix (0..32) or IPv6 prefix (0..128)
struct cidr_key {
	__u32 prefixlen;
	__u32 binary_id;
	__u8  family;
	__u8  proto;
	__u16 dst_port;
	__u8  dst_ip[16];
};

// Value for exact_allow_map and cidr_allow_map
struct allow_rule_val {
	__u32 rule_id;
	__u32 flags;
	__u64 expires_ns; // 0 = never expires; otherwise bpf_ktime_get_ns() deadline (TTL + 300s grace)
};

// Value for rate_bucket_map keyed by rule_id (atomic kernel token bucket)
// tokens_milli uses fixed-point 1000 = 1 token for sub-second precision.
struct rate_bucket {
	__u64 tokens_milli;
	__u64 last_refill_ns;
	__u32 max_conn_per_min;
	__u32 burst;
	__u64 dropped_count;
};

// Value for dns_orig_map keyed by bpf_get_socket_cookie(ctx)
struct dns_orig_dest {
	__u8  family;
	__u8  proto;
	__u16 orig_port; // host byte order
	__u32 tgid;
	__u32 binary_id;
	__u32 pad;
	__u8  orig_ip[16];
};

// Compact anomaly / telemetry event emitted via BPF_MAP_TYPE_RINGBUF
struct egress_event {
	__u64 timestamp_ns;
	__u32 tgid;
	__u32 binary_id;
	__u32 rule_id;
	__u16 dst_port;
	__u8  family;
	__u8  proto;
	__u8  action;
	__u8  reason;
	__u16 pad;
	__u8  dst_ip[16];
	char  comm[16];
};

#endif // __EGRESS_LOCK_H__
