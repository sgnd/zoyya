// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 Sugeng Agung Suganda
//
// The connect programs of zoyya: on each connect() of an IPv4 or IPv6
// socket in the cgroup tree they are attached to, they record who connects
// and where, and allow it. They never deny: every program has one exit, and
// it returns 1.
//
// Written from the kernel's documented interfaces (the BPF helpers, the
// cgroup sock_addr context, BTF and CO-RE). No kernel header is included,
// and no vmlinux.h: the few kernel types read here are declared below with
// only the fields used, and CO-RE finds their offsets in the running
// kernel's BTF.

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;

#define SEC(name) __attribute__((section(name), used))
#define __always_inline inline __attribute__((always_inline))

// The context of a cgroup sock_addr program (struct bpf_sock_addr of the
// kernel's BPF interface), up to the last field read here. Addresses and
// the port are in network byte order.
struct bpf_sock_addr {
	__u32 user_family;
	__u32 user_ip4;
	__u32 user_ip6[4];
	__u32 user_port;
	__u32 family;
	__u32 type;
	__u32 protocol;
};

// Kernel types read with CO-RE: only the fields used.
struct super_block {
	__u32 s_dev;
} __attribute__((preserve_access_index));

struct inode {
	unsigned long i_ino;
	struct super_block *i_sb;
} __attribute__((preserve_access_index));

struct file {
	struct inode *f_inode;
} __attribute__((preserve_access_index));

struct mm_struct {
	struct file *exe_file;
} __attribute__((preserve_access_index));

struct task_struct {
	__u64 start_boottime;
	struct mm_struct *mm;
	struct task_struct *group_leader;
} __attribute__((preserve_access_index));

// The helpers used, by their number in the kernel's list.
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static __u64 (*bpf_get_current_uid_gid)(void) = (void *)15;
static long (*bpf_get_current_comm)(void *buf, __u32 size) = (void *)16;
static __u64 (*bpf_get_current_task)(void) = (void *)35;
static __u64 (*bpf_get_socket_cookie)(void *ctx) = (void *)46;
static __u64 (*bpf_get_current_cgroup_id)(void) = (void *)80;
static long (*bpf_probe_read_kernel)(void *dst, __u32 size, const void *src) = (void *)113;
static long (*bpf_ringbuf_output)(void *ringbuf, void *data, __u64 size, __u64 flags) = (void *)130;

// read copies a kernel field, found by CO-RE. On a fault (a NULL pointer on
// the way, for a task without memory) the helper zeroes dst.
#define read(dst, src) \
	bpf_probe_read_kernel(&(dst), sizeof(dst), __builtin_preserve_access_index(&(src)))

#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define BPF_MAP_TYPE_RINGBUF 27

// conn is the ring the daemon reads events from. A full ring loses the
// event, conn_lost counts it, and the connect goes on.
struct {
	int (*type)[BPF_MAP_TYPE_RINGBUF];
	int (*max_entries)[4 << 20];
} conn SEC(".maps");

// conn_lost counts, per CPU, the events conn had no room for. The daemon
// adds up the CPUs and shows the sum in doctor.
struct {
	int (*type)[BPF_MAP_TYPE_PERCPU_ARRAY];
	int (*max_entries)[1];
	__u32 *key;
	__u64 *value;
} conn_lost SEC(".maps");

// conn_event is one connect. internal/sensor/linux mirrors it, and a test
// compares that mirror with this type's BTF.
struct conn_event {
	__u64 start_boottime; // of the process, ns since boot
	__u64 cgroup_id;
	__u64 cookie;         // of the socket
	__u64 exe_ino;        // inode of the executable
	__u32 exe_dev;        // device of the executable, kernel encoding
	__u32 tgid;           // the process
	__u32 tid;            // the thread
	__u32 uid;
	__u32 gid;
	__u32 port;           // network byte order in its first two bytes
	__u8 addr[16];        // network byte order; IPv4 in the first four bytes
	__u16 family;         // 2: IPv4, 10: IPv6
	__u16 protocol;       // 6: TCP, 17: UDP
	__u8 comm[16];
	__u32 pad;
};

// Puts struct conn_event into the object's BTF for that test. zoyyad does
// not load the data section it lands in.
struct conn_event *unused_conn_event __attribute__((unused));

static __always_inline void record_process(struct conn_event *ev, void *ctx)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u64 ug = bpf_get_current_uid_gid();
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct task_struct *leader = 0;
	struct mm_struct *mm = 0;
	struct file *exe = 0;
	struct inode *ino = 0;
	struct super_block *sb = 0;

	ev->tgid = id >> 32;
	ev->tid = (__u32)id;
	ev->uid = (__u32)ug;
	ev->gid = ug >> 32;
	ev->cgroup_id = bpf_get_current_cgroup_id();
	ev->cookie = bpf_get_socket_cookie(ctx);
	bpf_get_current_comm(ev->comm, sizeof(ev->comm));
	// The start of the process, its thread group's leader, as
	// /proc/<pid>/stat prints it; a thread has a start of its own.
	read(leader, task->group_leader);
	read(ev->start_boottime, leader->start_boottime);
	read(mm, task->mm);
	read(exe, mm->exe_file);
	read(ino, exe->f_inode);
	read(ev->exe_ino, ino->i_ino);
	read(sb, ino->i_sb);
	read(ev->exe_dev, sb->s_dev);
}

// output puts ev on the ring, or counts it as lost when the ring is full.
static __always_inline void output(struct conn_event *ev)
{
	__u32 key = 0;
	__u64 *lost;

	if (bpf_ringbuf_output(&conn, ev, sizeof(*ev), 0) != 0) {
		lost = bpf_map_lookup_elem(&conn_lost, &key);
		if (lost)
			__sync_fetch_and_add(lost, 1);
	}
}

SEC("cgroup/connect4")
int zoyya_connect4(struct bpf_sock_addr *ctx)
{
	struct conn_event ev = {};

	record_process(&ev, ctx);
	ev.family = 2;
	ev.protocol = ctx->protocol;
	ev.port = ctx->user_port;
	*(__u32 *)&ev.addr[0] = ctx->user_ip4;
	output(&ev);
	return 1;
}

SEC("cgroup/connect6")
int zoyya_connect6(struct bpf_sock_addr *ctx)
{
	struct conn_event ev = {};

	record_process(&ev, ctx);
	ev.family = 10;
	ev.protocol = ctx->protocol;
	ev.port = ctx->user_port;
	*(__u32 *)&ev.addr[0] = ctx->user_ip6[0];
	*(__u32 *)&ev.addr[4] = ctx->user_ip6[1];
	*(__u32 *)&ev.addr[8] = ctx->user_ip6[2];
	*(__u32 *)&ev.addr[12] = ctx->user_ip6[3];
	output(&ev);
	return 1;
}

char _license[] SEC("license") = "GPL";
