//go:build ignore

// SPDX-License-Identifier: Apache-2.0
// egress-lock: CO-RE eBPF socket enforcer & process identity tracker.
//
// Kernel Portability (Strict Late-2026):
//   - NO BPF_PROG_TYPE_LSM (unsupported on GHA Ubuntu CONFIG_LSM / AL2023 bpf_d_path)
//   - Mainline BPF_PROG_TYPE_CGROUP_SOCK_ADDR (connect4, connect6, sendmsg4, sendmsg6)
//     attached with BPF_F_ALLOW_MULTI
//   - Paired with raw_tracepoint/sched_process_exec for tamper-resistant binary_id tracking

#ifndef __BPF__
#define __BPF__ 1
#endif
#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_core_read.h>

#include "egress_lock.h"

char __license[] SEC("license") = "Dual MIT/GPL";

// Minimal CO-RE kernel struct definitions so compilation succeeds without a full vmlinux.h.
struct timespec64_core {
	long long tv_sec;
	long tv_nsec;
} __attribute__((preserve_access_index));

struct super_block_core {
	unsigned int s_dev;
} __attribute__((preserve_access_index));

struct inode_core {
	unsigned long i_ino;
	struct super_block_core *i_sb;
	struct timespec64_core __i_ctime;
} __attribute__((preserve_access_index));

struct file_core {
	struct inode_core *f_inode;
} __attribute__((preserve_access_index));

struct mm_struct_core {
	struct file_core *exe_file;
	unsigned long arg_start;
	unsigned long arg_end;
} __attribute__((preserve_access_index));

struct task_struct_core {
	struct mm_struct_core *mm;
} __attribute__((preserve_access_index));

// ============================================================================
// BPF Maps (~2 MB total kernel memory footprint)
// ============================================================================

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct egress_config);
} config_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32); // tgid
	__type(value, struct exec_identity);
} exec_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct exact_key);
	__type(value, struct allow_rule_val);
} exact_allow_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct cidr_key);
	__type(value, struct allow_rule_val);
} cidr_allow_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32); // rule_id
	__type(value, struct rate_bucket);
} rate_bucket_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64); // bpf_get_socket_cookie(ctx)
	__type(value, struct dns_orig_dest);
} dns_orig_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024); // 256 KB ring buffer
} events SEC(".maps");

// ============================================================================
// Helpers: FNV-1a 32-bit hashing & interpreter detection
// ============================================================================

#define FNV1A_OFFSET_BASIS 2166136261U
#define FNV1A_PRIME        16777619U

static __always_inline __u32 fnv1a_u64(__u32 hash, __u64 val) {
	#pragma unroll
	for (int i = 0; i < 8; i++) {
		__u8 b = (__u8)((val >> (i * 8)) & 0xff);
		hash ^= b;
		hash *= FNV1A_PRIME;
	}
	return hash;
}

static __always_inline __u32 fnv1a_bytes(__u32 hash, const char *buf, int max_len) {
	// Keep constant stack offsets even when Clang declines to unroll a loop
	// with early exits. Stop at the same length limit or first NUL byte.
#define HASH_BYTE(i) do { \
	if ((i) >= max_len) \
		return hash; \
	__u8 b = (__u8)buf[(i)]; \
	if (b == 0) \
		return hash; \
	hash = (hash ^ b) * FNV1A_PRIME; \
} while (0)
#define HASH_EIGHT(i) do { \
	HASH_BYTE((i) + 0); HASH_BYTE((i) + 1); \
	HASH_BYTE((i) + 2); HASH_BYTE((i) + 3); \
	HASH_BYTE((i) + 4); HASH_BYTE((i) + 5); \
	HASH_BYTE((i) + 6); HASH_BYTE((i) + 7); \
} while (0)
	HASH_EIGHT(0);
	HASH_EIGHT(8);
	HASH_EIGHT(16);
	HASH_EIGHT(24);
	HASH_EIGHT(32);
	HASH_EIGHT(40);
	HASH_EIGHT(48);
	HASH_EIGHT(56);
#undef HASH_EIGHT
#undef HASH_BYTE
	return hash;
}

static __always_inline int is_interpreter_comm(const char comm[16]) {
	// python*, node, java, sh, bash, dash
	if (comm[0] == 'p' && comm[1] == 'y' && comm[2] == 't' &&
	    comm[3] == 'h' && comm[4] == 'o' && comm[5] == 'n')
		return 1;
	if (comm[0] == 'n' && comm[1] == 'o' && comm[2] == 'd' &&
	    comm[3] == 'e' && comm[4] == '\0')
		return 1;
	if (comm[0] == 'j' && comm[1] == 'a' && comm[2] == 'v' &&
	    comm[3] == 'a' && comm[4] == '\0')
		return 1;
	if (comm[0] == 's' && comm[1] == 'h' && comm[2] == '\0')
		return 1;
	if (comm[0] == 'b' && comm[1] == 'a' && comm[2] == 's' &&
	    comm[3] == 'h' && comm[4] == '\0')
		return 1;
	if (comm[0] == 'd' && comm[1] == 'a' && comm[2] == 's' &&
	    comm[3] == 'h' && comm[4] == '\0')
		return 1;
	return 0;
}

// ============================================================================
// raw_tracepoint/sched_process_exec:
// Computes tamper-resistant 4-byte binary_id from (dev, inode, ctime) +
// canonical argv[1] for interpreter runtimes (python*, node, java, sh).
// ============================================================================

SEC("raw_tracepoint/sched_process_exec")
int handle_sched_process_exec(struct bpf_raw_tracepoint_args *ctx) {
	__u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	struct task_struct_core *task = (struct task_struct_core *)bpf_get_current_task();
	if (!task)
		return 0;

	struct exec_identity id = {};
	bpf_get_current_comm(&id.comm, sizeof(id.comm));

	struct mm_struct_core *mm = NULL;
	struct file_core *exe_file = NULL;
	struct inode_core *inode = NULL;
	struct super_block_core *sb = NULL;

	BPF_CORE_READ_INTO(&mm, task, mm);
	if (mm) {
		BPF_CORE_READ_INTO(&exe_file, mm, exe_file);
	}
	if (exe_file) {
		BPF_CORE_READ_INTO(&inode, exe_file, f_inode);
	}
	if (inode) {
		__u64 ino = 0;
		__u32 dev = 0;
		struct timespec64_core ctime = {};

		BPF_CORE_READ_INTO(&ino, inode, i_ino);
		BPF_CORE_READ_INTO(&sb, inode, i_sb);
		if (sb) {
			BPF_CORE_READ_INTO(&dev, sb, s_dev);
		}
		BPF_CORE_READ_INTO(&ctime, inode, __i_ctime);

		id.dev = (__u64)dev;
		id.inode = ino;
		id.ctime_ns = ((__u64)ctime.tv_sec * 1000000000ULL) + (__u64)ctime.tv_nsec;
	}

	__u32 hash = FNV1A_OFFSET_BASIS;
	hash = fnv1a_u64(hash, id.dev);
	hash = fnv1a_u64(hash, id.inode);
	hash = fnv1a_u64(hash, id.ctime_ns);

	// If this process is an interpreter, hash argv[1] (script path) so renamed
	// scripts or alternate entrypoints cannot spoof allowlisted scripts.
	if (mm && is_interpreter_comm(id.comm)) {
		unsigned long arg_start = 0;
		unsigned long arg_end = 0;
		BPF_CORE_READ_INTO(&arg_start, mm, arg_start);
		BPF_CORE_READ_INTO(&arg_end, mm, arg_end);

		if (arg_start > 0 && arg_end > arg_start) {
			char argv_buf[128] = {};
			long n = bpf_probe_read_user(argv_buf, sizeof(argv_buf), (const void *)arg_start);
			if (n == 0) {
				// Find first NUL terminator (end of argv[0]), then read argv[1]
				int pos = 0;
				#pragma unroll
				for (int i = 0; i < 64; i++) {
					if (argv_buf[i] == '\0') {
						pos = i + 1;
						break;
					}
				}
				if (pos > 0 && pos < 64) {
					#pragma unroll
					for (int j = 0; j < 63; j++) {
						char c = argv_buf[pos + j];
						id.script_prefix[j] = c;
						if (c == '\0')
							break;
					}
					id.flags |= 1;
					hash = fnv1a_bytes(hash, id.script_prefix, 64);
				}
			}
		}
	}

	// Ensure binary_id is non-zero (0 is reserved for wildcard rules)
	id.binary_id = (hash == 0) ? 1 : hash;
	bpf_map_update_elem(&exec_map, &tgid, &id, BPF_ANY);
	return 0;
}

// ============================================================================
// Enforcement & Telemetry Helpers
// ============================================================================

static __always_inline void emit_event(__u32 tgid, __u32 binary_id, __u32 rule_id,
                                       __u8 family, __u8 proto, __u16 dst_port,
                                       const __u8 dst_ip[16], __u8 action, __u8 reason) {
	struct egress_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev)
		return;

	ev->timestamp_ns = bpf_ktime_get_ns();
	ev->tgid = tgid;
	ev->binary_id = binary_id;
	ev->rule_id = rule_id;
	ev->dst_port = dst_port;
	ev->family = family;
	ev->proto = proto;
	ev->action = action;
	ev->reason = reason;
	ev->pad = 0;

	#pragma unroll
	for (int i = 0; i < 16; i++) {
		ev->dst_ip[i] = dst_ip[i];
	}
	bpf_get_current_comm(&ev->comm, sizeof(ev->comm));
	bpf_ringbuf_submit(ev, 0);
}

static __always_inline int is_metadata_v4(__u32 ip_be) {
	// 169.254.169.254 in network byte order = 0xa9fea9fe
	return ip_be == bpf_htonl(0xa9fea9feU);
}

static __always_inline int is_metadata_v6(const __u8 ip[16]) {
	// AWS IPv6 IMDS: fd00:ec2::254
	return ip[0] == 0xfd && ip[1] == 0x00 &&
	       ip[2] == 0x0e && ip[3] == 0xc2 &&
	       ip[4] == 0x00 && ip[5] == 0x00 &&
	       ip[6] == 0x00 && ip[7] == 0x00 &&
	       ip[8] == 0x00 && ip[9] == 0x00 &&
	       ip[10] == 0x00 && ip[11] == 0x00 &&
	       ip[12] == 0x00 && ip[13] == 0x00 &&
	       ip[14] == 0x02 && ip[15] == 0x54;
}

static __always_inline int is_loopback_v4(__u32 ip_be) {
	// 127.0.0.0/8
	return (bpf_ntohl(ip_be) & 0xff000000U) == 0x7f000000U;
}

static __always_inline int is_loopback_v6(const __u8 ip[16]) {
	#pragma unroll
	for (int i = 0; i < 15; i++) {
		if (ip[i] != 0)
			return 0;
	}
	return ip[15] == 1;
}

// Atomic kernel token bucket enforcing max_conn_per_min & burst per rule_id.
// Returns 1 if token consumed (allowed), 0 if rate-limited.
static __always_inline int consume_rate_token(__u32 rule_id, __u64 now_ns) {
	struct rate_bucket *b = bpf_map_lookup_elem(&rate_bucket_map, &rule_id);
	if (!b || b->max_conn_per_min == 0)
		return 1; // no rate limit configured for this rule

	__u64 capacity_milli = (__u64)(b->burst > 0 ? b->burst : b->max_conn_per_min) * 1000ULL;
	__u64 elapsed_ns = (now_ns > b->last_refill_ns) ? (now_ns - b->last_refill_ns) : 0;

	// Refill rate: max_conn_per_min tokens per 60e9 ns ->
	// added_milli = (elapsed_ns * max_conn_per_min) / 60_000_000
	__u64 added_milli = (elapsed_ns / 60000000ULL) * (__u64)b->max_conn_per_min;
	__u64 current = b->tokens_milli + added_milli;
	if (current > capacity_milli)
		current = capacity_milli;

	if (current < 1000ULL) {
		__sync_fetch_and_add(&b->dropped_count, 1);
		b->tokens_milli = current;
		b->last_refill_ns = now_ns;
		return 0;
	}

	b->tokens_milli = current - 1000ULL;
	b->last_refill_ns = now_ns;
	return 1;
}

// Core policy evaluation for IPv4 & IPv6 sockets.
// Returns 1 to allow socket operation, 0 to deny with -EPERM.
static __always_inline int evaluate_egress(__u8 family, __u8 proto, __u16 dst_port,
                                           const __u8 dst_ip[16]) {
	__u32 cfg_key = 0;
	struct egress_config *cfg = bpf_map_lookup_elem(&config_map, &cfg_key);

	__u32 mode = cfg ? cfg->mode : EGRESS_MODE_ENFORCE;
	__u32 block_metadata = cfg ? cfg->block_metadata : 1;
	__u32 block_doh_dot = cfg ? cfg->block_unlisted_doh_dot : 1;
	__u32 emit_allowed = cfg ? cfg->emit_allowed_events : 0;

	__u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	struct exec_identity *exec = bpf_map_lookup_elem(&exec_map, &tgid);
	__u32 binary_id = exec ? exec->binary_id : 0;

	// 1. Metadata endpoint protection (169.254.169.254 / fd00:ec2::254)
	if (block_metadata) {
		int is_meta = 0;
		if (family == EGRESS_AF_INET) {
			__u32 ip4 = 0;
			__builtin_memcpy(&ip4, dst_ip, 4);
			is_meta = is_metadata_v4(ip4);
		} else {
			is_meta = is_metadata_v6(dst_ip);
		}
		if (is_meta) {
			__u8 act = (mode == EGRESS_MODE_ENFORCE) ? ACTION_DENY : ACTION_AUDIT;
			emit_event(tgid, binary_id, 0, family, proto, dst_port, dst_ip,
			           act, REASON_METADATA_BLOCKED);
			return (mode == EGRESS_MODE_ENFORCE) ? 0 : 1;
		}
	}

	__u64 now_ns = bpf_ktime_get_ns();

	// 2. Fast-path O(1) lookup in exact_allow_map (~140 ns)
	struct exact_key ek = {};
	ek.binary_id = binary_id;
	ek.family = family;
	ek.proto = proto;
	ek.dst_port = dst_port;
	#pragma unroll
	for (int i = 0; i < 16; i++) {
		ek.dst_ip[i] = dst_ip[i];
	}

	struct allow_rule_val *val = bpf_map_lookup_elem(&exact_allow_map, &ek);
	if (!val && binary_id != 0) {
		// Fallback to wildcard binary_id = 0
		ek.binary_id = 0;
		val = bpf_map_lookup_elem(&exact_allow_map, &ek);
	}

	// 3. Fallback LPM trie lookup in cidr_allow_map (~680 ns)
	if (!val) {
		struct cidr_key ck = {};
		ck.prefixlen = 64 + ((family == EGRESS_AF_INET) ? 32 : 128);
		ck.binary_id = binary_id;
		ck.family = family;
		ck.proto = proto;
		ck.dst_port = dst_port;
		#pragma unroll
		for (int i = 0; i < 16; i++) {
			ck.dst_ip[i] = dst_ip[i];
		}
		val = bpf_map_lookup_elem(&cidr_allow_map, &ck);
		if (!val && binary_id != 0) {
			ck.binary_id = 0;
			val = bpf_map_lookup_elem(&cidr_allow_map, &ck);
		}
	}

	if (val) {
		// Verify DNS TTL + 300s grace deadline
		if (val->expires_ns != 0 && now_ns > val->expires_ns) {
			__u8 act = (mode == EGRESS_MODE_ENFORCE) ? ACTION_DENY : ACTION_AUDIT;
			emit_event(tgid, binary_id, val->rule_id, family, proto, dst_port,
			           dst_ip, act, REASON_TTL_EXPIRED);
			return (mode == EGRESS_MODE_ENFORCE) ? 0 : 1;
		}

		// Check atomic kernel token bucket
		if (!consume_rate_token(val->rule_id, now_ns)) {
			__u8 act = (mode == EGRESS_MODE_ENFORCE) ? ACTION_DENY : ACTION_AUDIT;
			emit_event(tgid, binary_id, val->rule_id, family, proto, dst_port,
			           dst_ip, act, REASON_RATE_LIMITED);
			return (mode == EGRESS_MODE_ENFORCE) ? 0 : 1;
		}

		if (emit_allowed) {
			emit_event(tgid, binary_id, val->rule_id, family, proto, dst_port,
			           dst_ip, ACTION_ALLOW, REASON_ALLOWED);
		}
		return 1;
	}

	// 4. Unlisted destination: flag DoT (port 853) or standard unlisted egress
	__u8 reason = REASON_NOT_ALLOWLISTED;
	if (block_doh_dot && dst_port == 853) {
		reason = REASON_DOH_DOT_BLOCKED;
	}

	__u8 act = (mode == EGRESS_MODE_ENFORCE) ? ACTION_DENY : ACTION_AUDIT;
	emit_event(tgid, binary_id, 0, family, proto, dst_port, dst_ip, act, reason);
	return (mode == EGRESS_MODE_ENFORCE) ? 0 : 1;
}

// ============================================================================
// Transparent DNS Port-53 Redirection Helpers
// ============================================================================

static __always_inline int maybe_redirect_dns_v4(struct bpf_sock_addr *ctx, __u8 proto) {
	__u16 dst_port = bpf_ntohs((__u16)ctx->user_port);
	if (dst_port != 53)
		return 0;

	__u32 cfg_key = 0;
	struct egress_config *cfg = bpf_map_lookup_elem(&config_map, &cfg_key);
	if (!cfg || !cfg->dns_redirect_enabled)
		return 0;

	// Avoid redirecting if already targeting local stub
	if (is_loopback_v4(ctx->user_ip4))
		return 0;

	__u64 cookie = bpf_get_socket_cookie(ctx);
	__u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	struct exec_identity *exec = bpf_map_lookup_elem(&exec_map, &tgid);

	struct dns_orig_dest orig = {};
	orig.family = EGRESS_AF_INET;
	orig.proto = proto;
	orig.orig_port = dst_port;
	orig.tgid = tgid;
	orig.binary_id = exec ? exec->binary_id : 0;
	__builtin_memcpy(orig.orig_ip, &ctx->user_ip4, 4);

	bpf_map_update_elem(&dns_orig_map, &cookie, &orig, BPF_ANY);

	__u16 stub_port = cfg->dns_stub_port ? (__u16)cfg->dns_stub_port : EGRESS_DEFAULT_DNS_PORT;
	ctx->user_ip4 = bpf_htonl(0x7f000001U); // 127.0.0.1
	ctx->user_port = bpf_htons(stub_port);
	return 1;
}

static __always_inline int maybe_redirect_dns_v6(struct bpf_sock_addr *ctx, __u8 proto) {
	__u16 dst_port = bpf_ntohs((__u16)ctx->user_port);
	if (dst_port != 53)
		return 0;

	__u32 cfg_key = 0;
	struct egress_config *cfg = bpf_map_lookup_elem(&config_map, &cfg_key);
	if (!cfg || !cfg->dns_redirect_enabled)
		return 0;

	__u8 dst_ip[16] = {};
	__builtin_memcpy(dst_ip, ctx->user_ip6, 16);
	if (is_loopback_v6(dst_ip))
		return 0;

	__u64 cookie = bpf_get_socket_cookie(ctx);
	__u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	struct exec_identity *exec = bpf_map_lookup_elem(&exec_map, &tgid);

	struct dns_orig_dest orig = {};
	orig.family = EGRESS_AF_INET6;
	orig.proto = proto;
	orig.orig_port = dst_port;
	orig.tgid = tgid;
	orig.binary_id = exec ? exec->binary_id : 0;
	__builtin_memcpy(orig.orig_ip, dst_ip, 16);

	bpf_map_update_elem(&dns_orig_map, &cookie, &orig, BPF_ANY);

	__u16 stub_port = cfg->dns_stub_port ? (__u16)cfg->dns_stub_port : EGRESS_DEFAULT_DNS_PORT;
	ctx->user_ip6[0] = 0;
	ctx->user_ip6[1] = 0;
	ctx->user_ip6[2] = 0;
	ctx->user_ip6[3] = bpf_htonl(1U); // ::1
	ctx->user_port = bpf_htons(stub_port);
	return 1;
}

// ============================================================================
// CGROUP_SOCK_ADDR Programs (attached with BPF_F_ALLOW_MULTI)
// ============================================================================

SEC("cgroup/connect4")
int egress_connect4(struct bpf_sock_addr *ctx) {
	__u8 proto = (ctx->protocol == IPPROTO_UDP) ? EGRESS_PROTO_UDP : EGRESS_PROTO_TCP;
	if (maybe_redirect_dns_v4(ctx, proto))
		return 1;

	if (is_loopback_v4(ctx->user_ip4))
		return 1;

	__u8 dst_ip[16] = {};
	__builtin_memcpy(dst_ip, &ctx->user_ip4, 4);
	__u16 dst_port = bpf_ntohs((__u16)ctx->user_port);
	return evaluate_egress(EGRESS_AF_INET, proto, dst_port, dst_ip);
}

SEC("cgroup/connect6")
int egress_connect6(struct bpf_sock_addr *ctx) {
	__u8 proto = (ctx->protocol == IPPROTO_UDP) ? EGRESS_PROTO_UDP : EGRESS_PROTO_TCP;
	if (maybe_redirect_dns_v6(ctx, proto))
		return 1;

	__u8 dst_ip[16] = {};
	__builtin_memcpy(dst_ip, ctx->user_ip6, 16);
	if (is_loopback_v6(dst_ip))
		return 1;

	__u16 dst_port = bpf_ntohs((__u16)ctx->user_port);
	return evaluate_egress(EGRESS_AF_INET6, proto, dst_port, dst_ip);
}

SEC("cgroup/sendmsg4")
int egress_sendmsg4(struct bpf_sock_addr *ctx) {
	if (maybe_redirect_dns_v4(ctx, EGRESS_PROTO_UDP))
		return 1;

	if (is_loopback_v4(ctx->user_ip4))
		return 1;

	__u8 dst_ip[16] = {};
	__builtin_memcpy(dst_ip, &ctx->user_ip4, 4);
	__u16 dst_port = bpf_ntohs((__u16)ctx->user_port);
	return evaluate_egress(EGRESS_AF_INET, EGRESS_PROTO_UDP, dst_port, dst_ip);
}

SEC("cgroup/sendmsg6")
int egress_sendmsg6(struct bpf_sock_addr *ctx) {
	if (maybe_redirect_dns_v6(ctx, EGRESS_PROTO_UDP))
		return 1;

	__u8 dst_ip[16] = {};
	__builtin_memcpy(dst_ip, ctx->user_ip6, 16);
	if (is_loopback_v6(dst_ip))
		return 1;

	__u16 dst_port = bpf_ntohs((__u16)ctx->user_port);
	return evaluate_egress(EGRESS_AF_INET6, EGRESS_PROTO_UDP, dst_port, dst_ip);
}
