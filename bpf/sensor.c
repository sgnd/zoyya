// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 Sugeng Agung Suganda
//
// The eBPF programs of zoyya's Linux sensor.
//
// The process programs, on the scheduler's tracepoints, keep the exec map:
// for each process, the file it ran at its last exec. The exec program
// writes the entry, the fork program copies it to a new process, and the
// exit program removes it when the last thread of the process ends. For
// the processes in the sensor's cgroup they also put an exec or fork record
// on the ring, from which the daemon proves each parent.
//
// The connect programs, on each connect() of an IPv4 or IPv6 socket in the
// cgroup tree they are attached to, record who connects and where, and
// check the process's executable against its exec entry. The send programs
// do the same for each send with an address on a UDP socket that is not
// connected. The socket programs keep the sock map: for each TCP and UDP
// socket, from its creation to its release, its network namespace and the
// last connect on it, which the connect programs write. The connect and
// send programs also say whether the socket is the kernel's, whether a
// kernel thread runs the hook, and for an MPTCP subflow the cookie of its
// MPTCP socket; each kernel socket they see is marked in socket-local
// storage. The iterator lists the kernel's UDP sockets of a network
// namespace with those facts, so the daemon can tell a tunnel that sends
// below every hook. The resolver program, on each send on a unix stream
// between a program and a local resolver (systemd-resolved, which
// nss-resolve asks over varlink), copies the send onto the DNS ring,
// charged to the program's account, so a name the resolver gives a program
// is that program's own. The DNS programs, on each packet a socket in the
// cgroup tree sends to port 53 or receives from it, copy the DNS message
// with the socket's cookie, network namespace and last connect onto a ring
// of their own, from which the daemon reads host names. They drop a record
// whose peer is not a resolver zoyyad takes answers from, and a record
// past the budget of the account that owns its socket, so one account
// cannot fill that ring. They also add each packet's length to its
// socket's byte count, sent or received, which the daemon reads.
//
// Every program has one exit. The exit of a socket program and of the DNS
// ingress program returns 1 (allow); a process program's and the
// iterator's return 0, the value the kernel ignores there. A connect or
// send program returns the verdict of the fail map (fail_verdict): 1
// unless the map says FAIL_CLOSED and the daemon's heartbeat in it is
// older than 3 seconds, and then 0 (deny) for every destination but the
// fail allow list: loopback while FAIL_ALLOW_LOCALHOST is set, and port 53
// of a resolver in fail_dns while FAIL_ALLOW_DNS is set. FAIL_OPEN is 0,
// the value of an entry nobody wrote, so a map zoyyad never wrote, a map
// it writes FAIL_OPEN to, and a lookup that fails all allow. On top, a connect or send program returns 0 for a
// destination the standing deny map denies, and the egress program drops
// an ICMP packet to one (icmp_verdict). A standing deny map nobody wrote
// is empty and denies nothing.
//
// Written from the kernel's documented interfaces (the BPF helpers, the
// cgroup sock_addr context, the raw tracepoint context, BTF and CO-RE). No
// kernel header is included, and no vmlinux.h: the few kernel types read
// here are declared below with only the fields used, and CO-RE finds their
// offsets in the running kernel's BTF.

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;

#define SEC(name) __attribute__((section(name), used))
#define __always_inline inline __attribute__((always_inline))

struct bpf_sock;

// The context of a cgroup sock_addr program (struct bpf_sock_addr of the
// kernel's BPF interface), up to the last field read here. Addresses and
// the port are in network byte order. sk is the socket, a pointer of 64
// bits.
struct bpf_sock_addr {
	__u32 user_family;
	__u32 user_ip4;
	__u32 user_ip6[4];
	__u32 user_port;
	__u32 family;
	__u32 type;
	__u32 protocol;
	__u32 msg_src_ip4;
	__u32 msg_src_ip6[4];
	union {
		struct bpf_sock *sk;
		__u64 sk_bits;
	} __attribute__((aligned(8)));
};

// The context of a cgroup sock program (struct bpf_sock of the kernel's
// BPF interface), up to the last field read here.
struct bpf_sock {
	__u32 bound_dev_if;
	__u32 family;
	__u32 type;
	__u32 protocol;
};

// The context of a cgroup skb program (struct __sk_buff of the kernel's
// BPF interface), up to the last field read here: the length of the
// packet, from its network header.
struct __sk_buff {
	__u32 len;
};

// The IP protocols of the sockets the sock map holds.
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17

// The ICMP protocols, which the egress program checks against the
// standing deny map.
#define IPPROTO_ICMP 1
#define IPPROTO_ICMPV6 58

// The context of a raw tracepoint program: the tracepoint's arguments.
// sched_process_fork passes (parent, child).
struct bpf_raw_tracepoint_args {
	__u64 args[2];
};

// Kernel types read with CO-RE: only the fields used.
struct super_block {
	__u32 s_dev;
	unsigned long s_magic;
} __attribute__((preserve_access_index));

struct inode {
	unsigned long i_ino;
	struct super_block *i_sb;
} __attribute__((preserve_access_index));

// btrfs's types, in the kernel's BTF or in the btrfs module's. On btrfs a
// file's device is its subvolume's (root->anon_dev), as stat gives it, and
// the inode is the vfs_inode inside struct btrfs_inode.
struct btrfs_root {
	__u32 anon_dev;
} __attribute__((preserve_access_index));

struct btrfs_inode {
	struct btrfs_root *root;
	struct inode vfs_inode;
} __attribute__((preserve_access_index));

#define BTRFS_SUPER_MAGIC 0x9123683EUL

struct file {
	struct inode *f_inode;
} __attribute__((preserve_access_index));

struct mm_struct {
	struct file *exe_file;
} __attribute__((preserve_access_index));

typedef struct {
	int counter;
} atomic_t;

struct signal_struct {
	atomic_t live;
} __attribute__((preserve_access_index));

struct task_struct {
	unsigned int flags;
	int pid;
	int tgid;
	__u64 start_boottime;
	struct mm_struct *mm;
	struct task_struct *group_leader;
	struct signal_struct *signal;
} __attribute__((preserve_access_index));

// PF_KTHREAD in task_struct.flags: the task is a kernel thread.
#define PF_KTHREAD 0x00200000

typedef struct {
	long long counter;
} atomic64_t;

// The socket types read with CO-RE. sk_kern_sock is a bit field: the
// kernel made the socket for itself (sock_create_kern). An MPTCP subflow
// is a TCP socket with is_mptcp set, whose ULP data is its subflow context,
// and the context's conn is the MPTCP socket a program opened.
struct sock_common {
	atomic64_t skc_cookie;
} __attribute__((preserve_access_index));

typedef struct {
	__u32 val;
} kuid_t;

struct cred {
	kuid_t uid;
} __attribute__((preserve_access_index));

struct sock {
	struct sock_common __sk_common;
	__u8 sk_kern_sock : 1;
	const struct cred *sk_peer_cred;
} __attribute__((preserve_access_index));

// The unix socket types read with CO-RE. peer is the socket at the other
// end of a stream; sk_peer_cred of a stream socket holds the credentials
// of the process at the other end, from connect(2) (unix(7), SO_PEERCRED).
struct unix_sock {
	struct sock sk;
	struct sock *peer;
} __attribute__((preserve_access_index));

struct socket {
	struct sock *sk;
} __attribute__((preserve_access_index));

struct iovec {
	void *iov_base;
	__u64 iov_len;
} __attribute__((preserve_access_index));

// The iterator of a send's bytes: since Linux 6.0 one user buffer may be
// ubuf (ITER_UBUF); since 6.4 the vector is __iov, before that iov.
enum iter_type {
	ITER_IOVEC,
	ITER_UBUF,
};

struct iov_iter {
	__u8 iter_type;
	__u64 iov_offset;
	__u64 count;
	const struct iovec *__iov;
	void *ubuf;
} __attribute__((preserve_access_index));

struct iov_iter___old {
	const struct iovec *iov;
} __attribute__((preserve_access_index));

struct msghdr {
	struct iov_iter msg_iter;
} __attribute__((preserve_access_index));

struct inet_sock {
	struct sock sk;
} __attribute__((preserve_access_index));

struct inet_connection_sock {
	struct inet_sock icsk_inet;
	void *icsk_ulp_data;
} __attribute__((preserve_access_index));

struct tcp_sock {
	struct inet_connection_sock inet_conn;
	__u8 is_mptcp;
} __attribute__((preserve_access_index));

struct mptcp_subflow_context {
	struct sock *conn;
} __attribute__((preserve_access_index));

struct udp_sock {
	struct inet_sock inet;
	__u8 encap_type;
} __attribute__((preserve_access_index));

// The context of the UDP socket iterator: its meta data, with the output,
// and one socket, NULL on the last call.
struct seq_file;

struct bpf_iter_meta {
	struct seq_file *seq;
};

struct bpf_iter__udp {
	struct bpf_iter_meta *meta;
	struct udp_sock *udp_sk;
};

// The helpers used, by their number in the kernel's list.
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)2;
static long (*bpf_map_delete_elem)(void *map, const void *key) = (void *)3;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static __u64 (*bpf_get_current_uid_gid)(void) = (void *)15;
static long (*bpf_get_current_comm)(void *buf, __u32 size) = (void *)16;
static __u64 (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_current_task_under_cgroup)(void *map, __u32 index) = (void *)37;
static __u64 (*bpf_get_socket_cookie)(void *ctx) = (void *)46;
static __u32 (*bpf_get_socket_uid)(void *skb) = (void *)47;
static __u64 (*bpf_get_current_cgroup_id)(void) = (void *)80;
static long (*bpf_probe_read_user)(void *dst, __u32 size, const void *src) = (void *)112;
static long (*bpf_probe_read_kernel)(void *dst, __u32 size, const void *src) = (void *)113;
static __u64 (*bpf_get_netns_cookie)(void *ctx) = (void *)122;
static __u64 (*bpf_ktime_get_boot_ns)(void) = (void *)125;
static long (*bpf_ringbuf_output)(void *ringbuf, void *data, __u64 size, __u64 flags) = (void *)130;
static __u64 (*bpf_ringbuf_query)(void *ringbuf, __u64 flags) = (void *)134;
static void *(*bpf_sk_storage_get)(void *map, void *sk, void *value, __u64 flags) = (void *)107;
static long (*bpf_skb_load_bytes)(const void *skb, __u32 offset, void *to, __u32 len) = (void *)26;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;
static void (*bpf_ringbuf_discard)(void *data, __u64 flags) = (void *)133;
static long (*bpf_seq_write)(struct seq_file *m, const void *data, __u32 len) = (void *)127;

// read copies a kernel field, found by CO-RE, and returns 0 when it could.
// On a fault (a NULL pointer on the way, for a task without memory) the
// helper zeroes dst.
#define read(dst, src) \
	bpf_probe_read_kernel(&(dst), sizeof(dst), __builtin_preserve_access_index(&(src)))

// The kinds of CO-RE facts about a field or a type (clang's
// __builtin_preserve_field_info and __builtin_preserve_type_info).
#define FIELD_BYTE_OFFSET 0
#define FIELD_BYTE_SIZE 1
#define FIELD_EXISTS 2
#define FIELD_LSHIFT_U64 4
#define FIELD_RSHIFT_U64 5
#define TYPE_EXISTS 0
#define ENUMVAL_EXISTS 0
#define ENUMVAL_VALUE 1

// field_offset is where field lies in type, in the running kernel.
#define field_offset(type, field) __builtin_preserve_field_info(((type *)0)->field, FIELD_BYTE_OFFSET)

// type_exists tells whether the running kernel, or a module loaded when the
// programs were, describes type. A program reads such a type only behind
// this test, so it still loads on a kernel without it.
#define type_exists(type) __builtin_preserve_type_info(*(type *)0, TYPE_EXISTS)

// read_bits reads the field of the kernel object at ptr (a bit field or
// a plain integer field), found by CO-RE, into dst. On a fault dst is 0.
#define read_bits(dst, ptr, field)                                                                   \
	({                                                                                         \
		__u64 bits_ = 0;                                                                   \
		bpf_probe_read_kernel(&bits_, __builtin_preserve_field_info((ptr)->field, FIELD_BYTE_SIZE), \
				      (const void *)(ptr) +                                        \
					      __builtin_preserve_field_info((ptr)->field, FIELD_BYTE_OFFSET)); \
		bits_ <<= __builtin_preserve_field_info((ptr)->field, FIELD_LSHIFT_U64);           \
		bits_ >>= __builtin_preserve_field_info((ptr)->field, FIELD_RSHIFT_U64);           \
		(dst) = bits_;                                                                     \
	})

#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define BPF_MAP_TYPE_CGROUP_ARRAY 8
#define BPF_MAP_TYPE_LRU_HASH 9
#define BPF_MAP_TYPE_LPM_TRIE 11
#define BPF_MAP_TYPE_SK_STORAGE 24
#define BPF_MAP_TYPE_RINGBUF 27

#define BPF_F_NO_PREALLOC 1
#define BPF_SK_STORAGE_GET_F_CREATE 1

#define BPF_ANY 0
#define BPF_NOEXIST 1

// BPF_RB_AVAIL_DATA asks bpf_ringbuf_query for the bytes on the ring that
// the daemon has not read yet.
#define BPF_RB_AVAIL_DATA 0

// TICK_NS turns a start time in ns since boot into the clock ticks of
// /proc/<pid>/stat (USER_HZ is 100), the unit of the exec map's key: the
// daemon writes entries for the processes that ran before the programs
// were loaded, and /proc gives it their start in ticks only.
#define TICK_NS 10000000ULL

// The exec map holds this many processes. A plain hash: it never evicts a
// live process. When it is full, a new process gets no entry.
#define EXEC_MAP_SIZE 131072

// EXEC_SHARE is how many entries one account may hold: a quarter of the
// map, so that one account cannot fill it for every other.
#define EXEC_SHARE (EXEC_MAP_SIZE / 4)

// RING_SIZE is the size of the ring events, in bytes.
#define RING_SIZE (4 << 20)

// SEND_ROOM is how full the ring may be for a send record to go on it: half.
// A server that answers each datagram with an address could otherwise fill
// the ring, and the exec and fork records lost then would make every parent
// unknown. Connect and process records keep the other half.
#define SEND_ROOM (RING_SIZE / 2)

// events is the ring the daemon reads: connect, send and process records,
// in the order they were made. A full ring loses the record; the count of
// its kind grows, and the connect, the send or the process goes on.
struct {
	int (*type)[BPF_MAP_TYPE_RINGBUF];
	int (*max_entries)[RING_SIZE];
} events SEC(".maps");

// conn_lost counts, per CPU, the connect records events had no room for.
// The daemon adds up the CPUs and shows the sum in doctor.
struct {
	int (*type)[BPF_MAP_TYPE_PERCPU_ARRAY];
	int (*max_entries)[1];
	__u32 *key;
	__u64 *value;
} conn_lost SEC(".maps");

// conn_lost_time holds, per CPU, when that CPU last lost a connect or send
// record, or left a send record off the ring: ns since boot, 0 before the
// first. The daemon takes the latest of the CPUs.
struct {
	int (*type)[BPF_MAP_TYPE_PERCPU_ARRAY];
	int (*max_entries)[1];
	__u32 *key;
	__u64 *value;
} conn_lost_time SEC(".maps");

// send_skipped counts, per CPU, the send records left off a ring that was
// fuller than SEND_ROOM.
struct {
	int (*type)[BPF_MAP_TYPE_PERCPU_ARRAY];
	int (*max_entries)[1];
	__u32 *key;
	__u64 *value;
} send_skipped SEC(".maps");

// proc_lost counts, per CPU, the process records events had no room for.
struct {
	int (*type)[BPF_MAP_TYPE_PERCPU_ARRAY];
	int (*max_entries)[1];
	__u32 *key;
	__u64 *value;
} proc_lost SEC(".maps");

// proc_key names one process for its whole life: its PID (the tgid) and
// the start of its thread group's leader, in clock ticks.
struct proc_key {
	__u64 start;
	__u32 tgid;
	__u32 pad;
};

// exec_entry is what the kernel ran for one process.
struct exec_entry {
	__u64 exe_ino;  // inode of the executable
	__u64 time;     // of the exec, ns since boot; 0 for an entry the daemon wrote
	__u32 exe_dev;  // device of the executable, kernel encoding
	__u32 uid;      // the account the entry is charged to
	__u32 flags;    // EXEC_CHARGED
	__u32 pad;
};

// EXEC_CHARGED: the entry counts in exec_uids for its uid. Entries the
// daemon writes for processes older than the programs do not.
#define EXEC_CHARGED 1

// exec_map: process key to the file the process ran at its last exec.
struct {
	int (*type)[BPF_MAP_TYPE_HASH];
	int (*max_entries)[EXEC_MAP_SIZE];
	struct proc_key *key;
	struct exec_entry *value;
} exec_map SEC(".maps");

// exec_uids: account to the number of exec entries charged to it. The
// daemon removes the accounts at 0 every hour.
struct {
	int (*type)[BPF_MAP_TYPE_HASH];
	int (*max_entries)[65536];
	__u32 *key;
	__u64 *value;
} exec_uids SEC(".maps");

// The slots of exec_misses.
#define MISS_FULL 0  // the exec map was full
#define MISS_SHARE 1 // the account held its share

// exec_misses counts, per CPU, the processes left without an exec entry,
// by cause.
struct {
	int (*type)[BPF_MAP_TYPE_PERCPU_ARRAY];
	int (*max_entries)[2];
	__u32 *key;
	__u64 *value;
} exec_misses SEC(".maps");

// exec_share_uid holds the last account that held its share, for doctor.
struct {
	int (*type)[BPF_MAP_TYPE_ARRAY];
	int (*max_entries)[1];
	__u32 *key;
	__u32 *value;
} exec_share_uid SEC(".maps");

// sensor_cgroup holds the cgroup the sensor watches. The process programs
// put records on the ring only for tasks in it; they keep the exec map for
// every process.
struct {
	int (*type)[BPF_MAP_TYPE_CGROUP_ARRAY];
	int (*max_entries)[1];
	__u32 *key;
	__u32 *value;
} sensor_cgroup SEC(".maps");

// The fail actions of the fail map. FAIL_OPEN is 0, the value of an entry
// nobody wrote: a fail map zoyyad never wrote never denies.
#define FAIL_OPEN 0
#define FAIL_CLOSED 1

// FAIL_AFTER is how old the heartbeat may be, in ns, before the connect and
// send programs apply the fail action themselves: 3 seconds.
#define FAIL_AFTER 3000000000ULL

// fail_state is the one entry of the fail map. internal/sensor/linux
// mirrors it, and a test compares that mirror with this type's BTF.
struct fail_state {
	__u64 heartbeat; // CLOCK_MONOTONIC ns of the decision loop's last pass; 0: never
	__u32 action;    // FAIL_OPEN or FAIL_CLOSED
	__u32 allow;     // FAIL_ALLOW_LOCALHOST, FAIL_ALLOW_DNS: the fail allow list
};

// The bits of fail_state.allow: what passes while the fail state is
// closed. 0, the value of an entry nobody wrote, lets nothing pass.
#define FAIL_ALLOW_LOCALHOST 1 // loopback (allow-localhost)
#define FAIL_ALLOW_DNS 2       // port 53 of a resolver in fail_dns (allow-dns)

// fail_map holds the fail action of the mode and the heartbeat of zoyyad's
// decision loop. It is pinned, so it outlives zoyyad with the links: a
// zoyyad that crashed, stopped or hangs stops writing the heartbeat, and
// the hooks then apply the fail action on their own. The heartbeat is on
// CLOCK_MONOTONIC (bpf_ktime_get_ns), which stops while the machine
// sleeps, so a resume does not age it.
struct {
	int (*type)[BPF_MAP_TYPE_ARRAY];
	int (*max_entries)[1];
	__u32 *key;
	struct fail_state *value;
} fail_map SEC(".maps");

// STANDING_KEYS is how many prefixes each standing deny map holds. A
// value is 16 KiB and the maps do not preallocate, so a map takes memory
// only for the prefixes it holds.
#define STANDING_KEYS 1024

// STANDING_PORT_BYTES is the size of one port bitmap: a bit per port.
#define STANDING_PORT_BYTES 8192

// standing_key4 and standing_key6 are the keys of the standing deny maps:
// a prefix length, then the address in network byte order, as an LPM trie
// reads it.
struct standing_key4 {
	__u32 prefixlen;
	__u8 addr[4];
};

struct standing_key6 {
	__u32 prefixlen;
	__u8 addr[16];
};

// standing_value is what a prefix denies, merged by the daemon from every
// held rule of the prefix and of each shorter prefix that covers it, since
// a look-up in an LPM trie returns the longest match only: all, every
// connection; icmp and icmp6, ICMP and ICMPv6; tcp and udp, the ports of
// those protocols, bit port % 8 of byte port / 8. The hook reads at most
// one byte of it, so the verifier walks a handful of paths.
struct standing_value {
	__u8 all;
	__u8 icmp;
	__u8 icmp6;
	__u8 pad;
	__u8 tcp[STANDING_PORT_BYTES];
	__u8 udp[STANDING_PORT_BYTES];
};

// standing4 and standing6 are the standing deny map, by family: the deny
// rules that the hooks can judge from the address, the port and the
// protocol, and that nothing can override (internal/rules, Standing). The
// connect and send programs apply them at every connect and send, and the
// egress program to every ICMP packet, whether zoyyad runs or not. They
// are pinned, so they hold while zoyyad is gone. A map zoyyad never wrote
// is empty and denies nothing.
struct {
	int (*type)[BPF_MAP_TYPE_LPM_TRIE];
	int (*max_entries)[STANDING_KEYS];
	int (*map_flags)[BPF_F_NO_PREALLOC];
	struct standing_key4 *key;
	struct standing_value *value;
} standing4 SEC(".maps");

struct {
	int (*type)[BPF_MAP_TYPE_LPM_TRIE];
	int (*max_entries)[STANDING_KEYS];
	int (*map_flags)[BPF_F_NO_PREALLOC];
	struct standing_key6 *key;
	struct standing_value *value;
} standing6 SEC(".maps");

// The flags of a connect record.
#define CONN_NO_EXEC_RECORD 1 // the process has no exec entry
#define CONN_EXE_CHANGED 2    // its executable is not the one of its exec entry
#define CONN_KERNEL_SOCKET 4  // the kernel made the socket for itself
#define CONN_KERNEL_THREAD 8  // a kernel thread runs the hook
#define CONN_MPTCP 16         // the socket is an MPTCP subflow

// The kinds of a connect record.
#define CONN_CONNECT 1 // a connect()
#define CONN_SEND 2    // a send with an address on a UDP socket that is not connected

// conn_event is one connect or send. internal/sensor/linux mirrors it, and
// a test compares that mirror with this type's BTF.
struct conn_event {
	__u64 start_boottime; // of the process, ns since boot
	__u64 cgroup_id;
	__u64 cookie;         // of the socket
	__u64 netns;          // cookie of the socket's network namespace
	__u64 time;           // of the connect or send, ns since boot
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
	__u32 flags;          // CONN_NO_EXEC_RECORD, CONN_EXE_CHANGED, CONN_KERNEL_SOCKET, CONN_KERNEL_THREAD, CONN_MPTCP
	__u32 kind;           // CONN_CONNECT or CONN_SEND
	__u32 pad;
	__u64 mptcp_cookie;   // CONN_MPTCP: the cookie of the subflow's MPTCP socket; 0 when it has none
};

// The sock map holds this many sockets. An LRU: when it is full, the
// socket used least recently loses its entry, and the daemon then knows
// nothing of it, which makes its program unknown.
#define SOCK_MAP_SIZE 65536

// sock_entry is what the sock map holds of one socket. A kernel socket
// that connects never runs the release program, so its entry stays until
// the LRU drops it.
struct sock_entry {
	__u64 netns;            // cookie of the socket's network namespace
	__u64 created;          // ns since boot, at sock_create; 0 when a connect made the entry
	struct conn_event last; // the last connect on the socket; its time is 0 before the first
};

// sock_map: socket cookie to what the kernel holds of that socket. The
// sock_create program adds a TCP or UDP socket, the connect programs keep
// its last connect, and the sock_release program removes it. A socket made
// before the programs were loaded gets its entry at its first connect.
struct {
	int (*type)[BPF_MAP_TYPE_LRU_HASH];
	int (*max_entries)[SOCK_MAP_SIZE];
	__u64 *key;
	struct sock_entry *value;
} sock_map SEC(".maps");

// sock_dropped counts, per CPU, the TCP and UDP sockets whose sock map
// entry was gone when they were released: the LRU dropped it (or the socket
// was made before the programs and never connected). A drop is counted when
// its socket is released, so the count lags the drop.
struct {
	int (*type)[BPF_MAP_TYPE_PERCPU_ARRAY];
	int (*max_entries)[1];
	__u32 *key;
	__u64 *value;
} sock_dropped SEC(".maps");

// The released map holds this many sockets.
#define UDP_RELEASED_SIZE 16384

// udp_released: the cookie of each UDP socket the sock_release program saw
// released. The daemon removes a cookie once it read it. An LRU: a dropped
// cookie only leaves a socket not proven closed.
struct {
	int (*type)[BPF_MAP_TYPE_LRU_HASH];
	int (*max_entries)[UDP_RELEASED_SIZE];
	__u64 *key;
	__u8 *value;
} udp_released SEC(".maps");

// kernel_marks marks each kernel socket a connect or send program saw. The
// mark lives and dies with the socket, and nothing evicts it.
struct {
	int (*type)[BPF_MAP_TYPE_SK_STORAGE];
	int (*map_flags)[BPF_F_NO_PREALLOC];
	int *key;
	__u8 *value;
} kernel_marks SEC(".maps");

// The unmarked hash holds this many cookies. It never evicts.
#define UNMARKED_SIZE 4096

// unmarked holds the cookie of each kernel socket a program saw but could
// not mark. The iterator says so of each socket in it, and the daemon
// leaves it out of the kernel's own.
struct {
	int (*type)[BPF_MAP_TYPE_HASH];
	int (*max_entries)[UNMARKED_SIZE];
	__u64 *key;
	__u8 *value;
} unmarked SEC(".maps");

// unmarked_full is 1 once a cookie found no room in unmarked: from then on
// some kernel socket a program saw may be neither marked nor in the hash.
struct {
	int (*type)[BPF_MAP_TYPE_ARRAY];
	int (*max_entries)[1];
	__u32 *key;
	__u32 *value;
} unmarked_full SEC(".maps");

// The bytes map holds this many sockets. An LRU: when it is full, the
// socket used least recently loses its entry and the bytes the daemon had
// not read from it yet.
#define SOCK_BYTES_SIZE 65536

// byte_count is what the bytes map holds of one socket: what it sent and
// received from the IP header on, and its owner at its first packet. The
// counts only grow; the daemon reads them and takes the difference.
// internal/sensor/linux mirrors it, and a test compares that mirror with
// this type's BTF.
struct byte_count {
	__u64 up;
	__u64 down;
	__u32 uid;
	__u32 pad;
};

// sock_bytes: socket cookie to its byte counts. The DNS programs, on every
// packet of the cgroup tree, add to it; the daemon reads it, and removes an
// entry that did not grow since its last read. It is not pinned: the
// counts start again with each start of zoyyad.
struct {
	int (*type)[BPF_MAP_TYPE_LRU_HASH];
	int (*max_entries)[SOCK_BYTES_SIZE];
	__u64 *key;
	struct byte_count *value;
} sock_bytes SEC(".maps");

// The flags of a kernel UDP socket the iterator lists.
#define KUDP_MARKED 1   // a connect or send program saw it
#define KUDP_UNMARKED 2 // a program saw it and could not mark it

// kernel_udp is one UDP socket the kernel made for itself, as the iterator
// lists it. internal/sensor/linux mirrors it.
struct kernel_udp {
	__u64 cookie;
	__u32 flags; // KUDP_MARKED, KUDP_UNMARKED
	__u8 encap;  // udp_sock.encap_type: 6 is rxrpc's
	__u8 pad[3];
};

// DNS_RING_SIZE is the size of the ring dns_events, in bytes: about 800
// records.
#define DNS_RING_SIZE (1 << 20)

// DNS_DATA is the most bytes of one DNS message a record holds: the size
// of an answer that fits a common path without fragments. A longer message
// is cut; it gives names only when its answer records end before the cut.
#define DNS_DATA 1232

#define DNS_PORT 53

// The directions of a DNS record.
#define DNS_OUT 1 // a query the socket sends to port 53
#define DNS_IN 2  // an answer the socket receives from port 53

// DNS_CREATED: the sensor saw the socket made, so netns is the network
// namespace it lives in for its whole life.
#define DNS_CREATED 1

// dns_events is the ring of the DNS records, apart from events, so that a
// flood of packets from port 53 can push out no connect or process record.
// A full ring loses the DNS record: dns_lost counts it, and so does the
// account of the record's socket.
struct {
	int (*type)[BPF_MAP_TYPE_RINGBUF];
	int (*max_entries)[DNS_RING_SIZE];
} dns_events SEC(".maps");

// dns_lost counts, per CPU, the DNS records dns_events had no room for.
struct {
	int (*type)[BPF_MAP_TYPE_PERCPU_ARRAY];
	int (*max_entries)[1];
	__u32 *key;
	__u64 *value;
} dns_lost SEC(".maps");

// DNS_RESOLVERS is how many resolvers dns_resolvers holds.
#define DNS_RESOLVERS 64

// dns_resolver is the address of one resolver the machine is configured to
// use. internal/sensor/linux mirrors it.
struct dns_resolver {
	__u32 family;  // 2: IPv4, 10: IPv6
	__u8 addr[16]; // network byte order; IPv4 in the first four bytes
};

// dns_resolvers holds the resolvers zoyyad takes answers from. While
// dns_filter is 1, a DNS record whose peer is not among them is dropped
// before the ring: zoyyad would ignore it anyway.
struct {
	int (*type)[BPF_MAP_TYPE_HASH];
	int (*max_entries)[DNS_RESOLVERS];
	struct dns_resolver *key;
	__u8 *value;
} dns_resolvers SEC(".maps");

// FAIL_DNS_KEYS is how many resolvers fail_dns holds.
#define FAIL_DNS_KEYS 64

// fail_dns holds the resolvers the machine is configured to use, as
// zoyyad wrote them. While the fail state is closed and FAIL_ALLOW_DNS is
// set, a connect or send to port 53 of one of them passes. It is pinned,
// so it holds while zoyyad is gone. A map nobody wrote is empty.
struct {
	int (*type)[BPF_MAP_TYPE_HASH];
	int (*max_entries)[FAIL_DNS_KEYS];
	struct dns_resolver *key;
	__u8 *value;
} fail_dns SEC(".maps");

// dns_filter is 1 while dns_resolvers holds every resolver zoyyad takes
// answers from; 0 (at load, and while zoyyad rewrites the map) lets every
// record through, and zoyyad sorts them.
struct {
	int (*type)[BPF_MAP_TYPE_ARRAY];
	int (*max_entries)[1];
	__u32 *key;
	__u32 *value;
} dns_filter SEC(".maps");

// DNS_RECORDS is how many DNS records one account may put on the ring in
// DNS_WINDOW ns, queries and answers alike; DNS_RECORDS_BIG for an account
// in dns_big (root and the resolver's account). A record past it is dropped
// and counted against its account, so one account cannot fill the ring.
#define DNS_RECORDS 256
#define DNS_RECORDS_BIG 2048
#define DNS_WINDOW 1000000000ULL

// DNS_ACCOUNTS is how many accounts dns_accounts holds. An account past
// them shares the one slot of dns_other_accounts.
#define DNS_ACCOUNTS 4096

// dns_account is what one account put on the ring, and what it lost.
// internal/sensor/linux mirrors it.
struct dns_account {
	__u64 since; // ns, bpf_ktime_get_ns: the start of the window
	__u64 n;     // records in the window
	__u64 over;  // records dropped past the account's budget, since the load
	__u64 full;  // records the ring had no room for, since the load
};

// dns_accounts: the account (the uid that owns the socket) to its records.
struct {
	int (*type)[BPF_MAP_TYPE_HASH];
	int (*max_entries)[DNS_ACCOUNTS];
	__u32 *key;
	struct dns_account *value;
} dns_accounts SEC(".maps");

// dns_other_accounts is the one slot of every account dns_accounts had no
// room for.
struct {
	int (*type)[BPF_MAP_TYPE_ARRAY];
	int (*max_entries)[1];
	__u32 *key;
	struct dns_account *value;
} dns_other_accounts SEC(".maps");

// DNS_OWNER_PREFIXES is how many uid prefixes dns_owners holds.
#define DNS_OWNER_PREFIXES 65536

// dns_owner_key is a uid prefix: the uid in network byte order, so that the
// trie matches its high bits first. internal/sensor/linux mirrors it.
struct dns_owner_key {
	__u32 prefixlen;
	__u8 uid[4];
};

// dns_owners maps the uids of each range of /etc/subuid to the account of
// the range's owner, so one person's subordinate uids share one budget.
// zoyyad writes it; a uid in no range is its own account.
struct {
	int (*type)[BPF_MAP_TYPE_LPM_TRIE];
	int (*max_entries)[DNS_OWNER_PREFIXES];
	int (*map_flags)[BPF_F_NO_PREALLOC];
	struct dns_owner_key *key;
	__u32 *value;
} dns_owners SEC(".maps");

// owner_of is the account uid counts as: the owner of its subuid range, or
// uid itself.
static __always_inline __u32 owner_of(__u32 uid)
{
	struct dns_owner_key k = {.prefixlen = 32};
	__u32 *owner;

	k.uid[0] = uid >> 24;
	k.uid[1] = uid >> 16;
	k.uid[2] = uid >> 8;
	k.uid[3] = uid;
	owner = bpf_map_lookup_elem(&dns_owners, &k);
	if (owner)
		uid = *owner;
	return uid;
}

// dns_big holds the accounts with the budget DNS_RECORDS_BIG; zoyyad
// writes it.
struct {
	int (*type)[BPF_MAP_TYPE_HASH];
	int (*max_entries)[16];
	__u32 *key;
	__u8 *value;
} dns_big SEC(".maps");

// The slots of dns_dropped, which counts per CPU the DNS records dropped
// before the ring.
#define DNS_DROP_NOT_RESOLVER 0 // the peer is not in dns_resolvers
#define DNS_DROP_OVER 1         // a record past its account's budget

struct {
	int (*type)[BPF_MAP_TYPE_PERCPU_ARRAY];
	int (*max_entries)[2];
	__u32 *key;
	__u64 *value;
} dns_dropped SEC(".maps");

// dns_event is one DNS query or answer. internal/sensor/linux mirrors it.
struct dns_event {
	__u64 cookie;      // of the socket
	__u64 netns;       // DNS_CREATED: cookie of the socket's network namespace; else 0
	__u64 owner_start; // the process of the socket's last connect: its start, ns since boot; 0 for none
	__u32 owner_tgid;  // and its PID
	__u32 len;         // bytes of the message in data
	__u8 addr[16];     // the resolver: network byte order; IPv4 in the first four bytes
	__u16 port;        // the resolver's port, host byte order
	__u16 family;      // 2: IPv4, 10: IPv6
	__u8 dir;          // DNS_OUT or DNS_IN
	__u8 protocol;     // 6: TCP, 17: UDP
	__u8 flags;        // DNS_CREATED
	__u8 pad;
	__u32 wire_len;    // bytes of the message in the packet, before the cut to DNS_DATA
	__u32 uid;         // the account that owns the socket: the owner of its subuid range
	__u8 data[DNS_DATA]; // UDP: the message; TCP: the segment, with the message's length first
};

// RESOLVER_DATA is the most bytes of one send between a program and a
// local resolver a record holds; a longer send is cut. internal/sensor/linux
// mirrors it.
#define RESOLVER_DATA 2048

// The directions of a resolver record.
#define RESOLVER_REQUEST 1 // the program's send to the resolver
#define RESOLVER_REPLY 2   // the resolver's send to the program

// resolver_uids holds the accounts local resolvers run as; zoyyad writes
// it. Root is never among them.
struct {
	int (*type)[BPF_MAP_TYPE_HASH];
	int (*max_entries)[16];
	__u32 *key;
	__u8 *value;
} resolver_uids SEC(".maps");


// resolver_event is one send between a program and a local resolver, on
// the DNS ring. Its size differs from dns_event's, which is how the daemon
// tells the two apart. internal/sensor/linux mirrors it.
struct resolver_event {
	__u64 stream;       // the program's end of the stream, the same for a request and its reply
	__u64 client_start; // RESOLVER_REQUEST: the program's start, ns since boot
	__u32 client_tgid;  // RESOLVER_REQUEST: the program
	__u32 uid;          // the program's account: the owner of its subuid range
	__u32 len;          // bytes of the send in data
	__u32 wire_len;     // bytes of the send
	__u8 dir;           // RESOLVER_REQUEST or RESOLVER_REPLY
	__u8 pad[7];
	__u8 data[RESOLVER_DATA];
};

// The kinds of a process record.
#define PROC_EXEC 1
#define PROC_FORK 2

// proc_event is one exec or fork. Its size differs from conn_event's, which
// is how the daemon tells the two apart on the ring.
struct proc_event {
	__u64 start;          // of the process, ns since boot
	__u64 parent_start;   // fork: of the process that forked, ns since boot
	__u64 exe_ino;        // exec: inode of the executable
	__u64 time;           // ns since boot
	__u32 exe_dev;        // exec: device of the executable, kernel encoding
	__u32 tgid;           // the process
	__u32 parent_tgid;    // fork: the process that forked
	__u32 kind;           // PROC_EXEC or PROC_FORK
	__u8 comm[16];        // exec: the name after the exec
};

// Put both record types into the object's BTF for the layout tests.
// zoyyad does not load the data section they land in.
struct conn_event *unused_conn_event __attribute__((unused));
struct proc_event *unused_proc_event __attribute__((unused));
struct kernel_udp *unused_kernel_udp __attribute__((unused));
struct dns_event *unused_dns_event __attribute__((unused));
struct dns_resolver *unused_dns_resolver __attribute__((unused));
struct dns_owner_key *unused_dns_owner_key __attribute__((unused));
struct resolver_event *unused_resolver_event __attribute__((unused));
struct fail_state *unused_fail_state __attribute__((unused));
struct standing_value *unused_standing_value __attribute__((unused));
struct standing_key4 *unused_standing_key4 __attribute__((unused));
struct standing_key6 *unused_standing_key6 __attribute__((unused));

// count adds one to slot of the per-CPU count map.
static __always_inline void count(void *map, __u32 slot)
{
	__u64 *n = bpf_map_lookup_elem(map, &slot);

	if (n)
		__sync_fetch_and_add(n, 1);
}

// file_identity reads the device and inode of f, the way every program
// records a file: the device as stat gives it. That is the file system's,
// except on btrfs, where it is the subvolume's: btrfs numbers inodes per
// subvolume, so a file of another subvolume may have the same number. A
// kernel that does not describe btrfs's types gives the file system's
// device there, which stat never shows, so no program on btrfs is proven.
// A NULL f gives zeroes, and so does a read that fails.
static __always_inline void file_identity(struct file *f, __u32 *dev, __u64 *ino)
{
	struct inode *in = 0;
	struct super_block *sb = 0;
	struct btrfs_inode *bi;
	struct btrfs_root *root = 0;
	unsigned long magic = 0;

	read(in, f->f_inode);
	read(*ino, in->i_ino);
	read(sb, in->i_sb);
	read(*dev, sb->s_dev);
	read(magic, sb->s_magic);
	if (type_exists(struct btrfs_inode) && magic == BTRFS_SUPER_MAGIC) {
		bi = (struct btrfs_inode *)((void *)in - field_offset(struct btrfs_inode, vfs_inode));
		read(root, bi->root);
		read(*dev, root->anon_dev);
	}
}

// exe_of is the executable of task; NULL for a task without memory.
static __always_inline struct file *exe_of(struct task_struct *task)
{
	struct mm_struct *mm = 0;
	struct file *exe = 0;

	read(mm, task->mm);
	read(exe, mm->exe_file);
	return exe;
}

// leader_start is the start of task's process, its thread group's leader,
// in ns since boot, as /proc/<pid>/stat prints it; a thread has a start of
// its own.
static __always_inline __u64 leader_start(struct task_struct *task)
{
	struct task_struct *leader = 0;
	__u64 start = 0;

	read(leader, task->group_leader);
	read(start, leader->start_boottime);
	return start;
}

// The answers of charge.
#define CHARGED 0  // the entry counts for its account
#define AT_SHARE 1 // the account holds its share
#define NO_ROOM 2  // exec_uids has no room for another account

// charge counts one more entry for uid, unless uid already holds its share
// or exec_uids has no room for it. Two CPUs may both pass the test at
// once, so an account can pass its share by at most the number of CPUs.
static __always_inline int charge(__u32 uid)
{
	__u64 zero = 0;
	__u64 *n = bpf_map_lookup_elem(&exec_uids, &uid);

	if (!n) {
		bpf_map_update_elem(&exec_uids, &uid, &zero, BPF_NOEXIST);
		n = bpf_map_lookup_elem(&exec_uids, &uid);
	}
	if (!n)
		return NO_ROOM;
	if (*n >= EXEC_SHARE)
		return AT_SHARE;
	__sync_fetch_and_add(n, 1);
	return CHARGED;
}

// uncharge counts one entry less for uid.
static __always_inline void uncharge(__u32 uid)
{
	__u64 *n = bpf_map_lookup_elem(&exec_uids, &uid);

	if (n && *n > 0)
		__sync_fetch_and_add(n, -1);
}

// exec_drop removes the exec entry of key. When two threads of a process
// end at once, both may come here; only the one whose delete removed the
// entry uncharges it.
static __always_inline void exec_drop(struct proc_key *key)
{
	struct exec_entry *e = bpf_map_lookup_elem(&exec_map, key);
	__u32 uid, flags;

	if (!e)
		return;
	uid = e->uid;
	flags = e->flags;
	if (bpf_map_delete_elem(&exec_map, key) == 0 && (flags & EXEC_CHARGED))
		uncharge(uid);
}

// exec_put writes val as the exec entry of key, charged to val->uid, in
// place of any entry key has. An account past its share, a full map, or a
// full exec_uids leaves the process without an entry, and the miss is
// counted: the last two as a full map.
//
// Every path runs on to the one count at the end, with no return before
// it: clang laid out an early return of this function as a block after the
// program's exit, which jumped back into the program.
static __always_inline void exec_put(struct proc_key *key, struct exec_entry *val)
{
	__u32 zero = 0;
	int charged, miss = -1;

	exec_drop(key);
	charged = charge(val->uid);
	if (charged == AT_SHARE) {
		miss = MISS_SHARE;
		bpf_map_update_elem(&exec_share_uid, &zero, &val->uid, BPF_ANY);
	} else if (charged == NO_ROOM) {
		miss = MISS_FULL;
	} else {
		val->flags = EXEC_CHARGED;
		if (bpf_map_update_elem(&exec_map, key, val, BPF_ANY) != 0) {
			uncharge(val->uid);
			miss = MISS_FULL;
		}
	}
	if (miss >= 0)
		count(&exec_misses, miss);
}

// watched tells whether the current task is in the sensor's cgroup.
static __always_inline int watched(void)
{
	return bpf_current_task_under_cgroup(&sensor_cgroup, 0) == 1;
}

// output puts the record at data on the ring, or adds one to lost.
static __always_inline void output(void *data, __u64 size, void *lost)
{
	if (bpf_ringbuf_output(&events, data, size, 0) != 0)
		count(lost, 0);
}

SEC("raw_tp/sched_process_exec")
int zoyya_exec(void *ctx)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct exec_entry val = {};
	struct proc_key key = {};
	struct proc_event ev = {};

	ev.kind = PROC_EXEC;
	ev.tgid = bpf_get_current_pid_tgid() >> 32;
	ev.start = leader_start(task);
	ev.time = bpf_ktime_get_boot_ns();
	// The tracepoint fires after the new image is loaded: exe_file is the
	// file the process now runs, the one /proc/<pid>/exe names.
	file_identity(exe_of(task), &ev.exe_dev, &ev.exe_ino);
	bpf_get_current_comm(ev.comm, sizeof(ev.comm));
	key.tgid = ev.tgid;
	key.start = ev.start / TICK_NS;
	val.exe_ino = ev.exe_ino;
	val.exe_dev = ev.exe_dev;
	val.time = ev.time;
	val.uid = (__u32)bpf_get_current_uid_gid();
	// The entry is written before the record goes on the ring, so a
	// connect right after the exec finds it.
	if (val.exe_ino != 0)
		exec_put(&key, &val);
	else
		exec_drop(&key);
	if (watched())
		output(&ev, sizeof(ev), &proc_lost);
	return 0;
}

SEC("raw_tp/sched_process_fork")
int zoyya_fork(struct bpf_raw_tracepoint_args *ctx)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct task_struct *child = (struct task_struct *)ctx->args[1];
	struct exec_entry *e, copy;
	struct proc_key parent = {}, key = {};
	struct proc_event ev = {};
	unsigned int flags = 0;
	int pid = 0, tgid = 0;

	read(pid, child->pid);
	read(tgid, child->tgid);
	read(flags, child->flags);
	// A new thread has its process's key already, and a kernel thread runs
	// no file: only a new user process gets an entry and a record. The
	// tracepoint fires before the child runs, so the child cannot swap its
	// executable before its entry is there.
	if (pid != 0 && pid == tgid && !(flags & PF_KTHREAD)) {
		ev.kind = PROC_FORK;
		ev.tgid = tgid;
		read(ev.start, child->start_boottime);
		ev.parent_tgid = bpf_get_current_pid_tgid() >> 32;
		ev.parent_start = leader_start(task);
		ev.time = bpf_ktime_get_boot_ns();
		parent.tgid = ev.parent_tgid;
		parent.start = ev.parent_start / TICK_NS;
		key.tgid = ev.tgid;
		key.start = ev.start / TICK_NS;
		// The child runs its parent's file: it gets a copy of its parent's
		// entry, charged to the forking account. A parent without an entry
		// has a child without one.
		e = bpf_map_lookup_elem(&exec_map, &parent);
		if (e) {
			copy = *e;
			copy.uid = (__u32)bpf_get_current_uid_gid();
			exec_put(&key, &copy);
		}
		if (watched())
			output(&ev, sizeof(ev), &proc_lost);
	}
	return 0;
}

SEC("raw_tp/sched_process_exit")
int zoyya_exit(void *ctx)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct signal_struct *signal = 0;
	struct proc_key key = {};
	int live = 1;

	// do_exit takes the task out of signal->live before this tracepoint, so
	// the last thread of a process to exit reads 0. A thread reads 0 only
	// once every thread has done so. A read that fails keeps the entry for
	// the daemon's sweep.
	if (read(signal, task->signal) == 0 && read(live, signal->live.counter) == 0 && live == 0) {
		key.tgid = bpf_get_current_pid_tgid() >> 32;
		key.start = leader_start(task) / TICK_NS;
		exec_drop(&key);
	}
	return 0;
}

// record_process fills in ev who runs the hook now, on which socket, and
// when.
static __always_inline void record_process(struct conn_event *ev, void *ctx, __u32 kind)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u64 ug = bpf_get_current_uid_gid();
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct exec_entry *e;
	struct proc_key key = {};
	unsigned int task_flags = 0;

	ev->kind = kind;
	ev->time = bpf_ktime_get_boot_ns();
	ev->tgid = id >> 32;
	ev->tid = (__u32)id;
	ev->uid = (__u32)ug;
	ev->gid = ug >> 32;
	ev->cgroup_id = bpf_get_current_cgroup_id();
	ev->cookie = bpf_get_socket_cookie(ctx);
	ev->netns = bpf_get_netns_cookie(ctx);
	bpf_get_current_comm(ev->comm, sizeof(ev->comm));
	ev->start_boottime = leader_start(task);
	file_identity(exe_of(task), &ev->exe_dev, &ev->exe_ino);
	// The executable must be the file the process ran at its exec: prctl
	// PR_SET_MM_MAP with exe_fd points exe_file at another file without an
	// exec.
	key.tgid = ev->tgid;
	key.start = ev->start_boottime / TICK_NS;
	e = bpf_map_lookup_elem(&exec_map, &key);
	if (!e)
		ev->flags = CONN_NO_EXEC_RECORD;
	else if (e->exe_dev != ev->exe_dev || e->exe_ino != ev->exe_ino)
		ev->flags = CONN_EXE_CHANGED;
	read(task_flags, task->flags);
	if (task_flags & PF_KTHREAD)
		ev->flags |= CONN_KERNEL_THREAD;
}

// kernel_sock is the kernel's struct sock behind ctx->sk, as a plain
// address the CO-RE reads take: the verifier allows no arithmetic on the
// socket pointer itself, so its value is copied through the stack.
static __always_inline struct sock *kernel_sock(struct bpf_sock_addr *ctx)
{
	struct bpf_sock *bs = ctx->sk;
	struct sock *sk = 0;

	bpf_probe_read_kernel(&sk, sizeof(sk), &bs);
	return sk;
}

// record_socket fills in ev whether its socket is the kernel's and, for an
// MPTCP subflow, the cookie of the MPTCP socket it belongs to. The MPTCP
// socket got its cookie at sock_create. A kernel without MPTCP has no
// is_mptcp and no subflow context, and its records never carry CONN_MPTCP.
static __always_inline void record_socket(struct conn_event *ev, struct bpf_sock_addr *ctx)
{
	struct sock *sk = kernel_sock(ctx);
	struct tcp_sock *tp = (struct tcp_sock *)sk;
	struct mptcp_subflow_context *sf = 0;
	struct sock *conn = 0;
	__u8 kern = 0, mptcp = 0;

	read_bits(kern, sk, sk_kern_sock);
	if (kern)
		ev->flags |= CONN_KERNEL_SOCKET;
	if (ctx->protocol == IPPROTO_TCP && type_exists(struct mptcp_subflow_context) &&
	    __builtin_preserve_field_info(tp->is_mptcp, FIELD_EXISTS)) {
		read_bits(mptcp, tp, is_mptcp);
		if (mptcp) {
			ev->flags |= CONN_MPTCP;
			read(sf, tp->inet_conn.icsk_ulp_data);
			read(conn, sf->conn);
			read(ev->mptcp_cookie, conn->__sk_common.skc_cookie.counter);
		}
	}
}

// mark_kernel marks the socket of ctx, when it is the kernel's, so the
// iterator knows a program saw it. A mark that cannot be made puts the
// socket's cookie into unmarked, and a cookie that finds no room there
// sets unmarked_full.
static __always_inline void mark_kernel(struct conn_event *ev, struct bpf_sock_addr *ctx)
{
	__u8 one = 1, *m;
	__u32 zero = 0, full = 1;

	if (ev->flags & CONN_KERNEL_SOCKET) {
		m = bpf_sk_storage_get(&kernel_marks, ctx->sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
		if (m)
			*m = 1;
		else if (bpf_map_update_elem(&unmarked, &ev->cookie, &one, BPF_ANY) != 0)
			bpf_map_update_elem(&unmarked_full, &zero, &full, BPF_ANY);
	}
}

// record_v4 fills in ev one connect or send to an IPv4 address.
static __always_inline void record_v4(struct conn_event *ev, struct bpf_sock_addr *ctx, __u32 kind)
{
	record_process(ev, ctx, kind);
	record_socket(ev, ctx);
	mark_kernel(ev, ctx);
	ev->family = 2;
	ev->protocol = ctx->protocol;
	ev->port = ctx->user_port;
	*(__u32 *)&ev->addr[0] = ctx->user_ip4;
}

// record_v6 fills in ev one connect or send to an IPv6 address.
static __always_inline void record_v6(struct conn_event *ev, struct bpf_sock_addr *ctx, __u32 kind)
{
	record_process(ev, ctx, kind);
	record_socket(ev, ctx);
	mark_kernel(ev, ctx);
	ev->family = 10;
	ev->protocol = ctx->protocol;
	ev->port = ctx->user_port;
	*(__u32 *)&ev->addr[0] = ctx->user_ip6[0];
	*(__u32 *)&ev->addr[4] = ctx->user_ip6[1];
	*(__u32 *)&ev->addr[8] = ctx->user_ip6[2];
	*(__u32 *)&ev->addr[12] = ctx->user_ip6[3];
}

// keep_connect makes s->last the last connect of its socket, in place of
// the one before, with no time limit: a connected UDP socket sends with no
// hook, so its next packet may come hours after its connect. The entry is
// written whole by one update. A read from user space that races an
// update may still copy a mix of the two, since the LRU reuses the old
// element at once; the daemon checks the record's own cookie. A socket
// without an entry (made before the programs were
// loaded, or dropped by the LRU) gets one, with the network namespace the
// connect saw. Only TCP and UDP sockets are kept, as at sock_create.
static __always_inline void keep_connect(struct sock_entry *s)
{
	struct sock_entry *e;

	if (s->last.protocol == IPPROTO_TCP || s->last.protocol == IPPROTO_UDP) {
		e = bpf_map_lookup_elem(&sock_map, &s->last.cookie);
		s->netns = s->last.netns;
		if (e) {
			s->netns = e->netns;
			s->created = e->created;
		}
		bpf_map_update_elem(&sock_map, &s->last.cookie, s, BPF_ANY);
	}
}

// stamp_loss notes the time of a connect or send record that is not on
// the ring.
static __always_inline void stamp_loss(void)
{
	__u32 zero = 0;
	__u64 *t = bpf_map_lookup_elem(&conn_lost_time, &zero);

	if (t)
		*t = bpf_ktime_get_boot_ns();
}

// output_conn puts the connect or send record ev on the ring, or counts
// it as lost and notes when.
static __always_inline void output_conn(struct conn_event *ev)
{
	if (bpf_ringbuf_output(&events, ev, sizeof(*ev), 0) != 0) {
		count(&conn_lost, 0);
		stamp_loss();
	}
}

// host_port turns the port of a sock_addr context, in network byte order
// in the low 16 bits, into host byte order. The object is little-endian.
static __always_inline __u16 host_port(__u32 p)
{
	return ((p & 0xff) << 8) | ((p >> 8) & 0xff);
}

// loopback4 tells whether addr, in network byte order, is in 127.0.0.0/8.
// The object is little-endian, so the first byte on the wire is the low
// byte.
static __always_inline int loopback4(__u32 addr)
{
	return (addr & 0xff) == 127;
}

// loopback6 tells whether the IPv6 address of ctx is ::1, or an IPv4-mapped
// address in 127.0.0.0/8.
static __always_inline int loopback6(struct bpf_sock_addr *ctx)
{
	__u32 a0 = ctx->user_ip6[0], a1 = ctx->user_ip6[1];
	__u32 a2 = ctx->user_ip6[2], a3 = ctx->user_ip6[3];

	return a0 == 0 && a1 == 0 &&
	       ((a2 == 0 && a3 == 0x01000000) || (a2 == 0xffff0000 && (a3 & 0xff) == 127));
}

// fail_dns_key_of fills k with the destination of ctx: an IPv4-mapped
// IPv6 address as IPv4, as zoyyad writes the resolvers. v6 is a constant
// of the program (connect6, sendmsg6), so each program reads only the
// address fields the verifier lets its attach type read.
static __always_inline void fail_dns_key_of(struct bpf_sock_addr *ctx, int v6, struct dns_resolver *k)
{
	__u32 a0, a1, a2, a3;

	if (!v6) {
		k->family = 2;
		*(__u32 *)&k->addr[0] = ctx->user_ip4;
	} else {
		a0 = ctx->user_ip6[0];
		a1 = ctx->user_ip6[1];
		a2 = ctx->user_ip6[2];
		a3 = ctx->user_ip6[3];
		if (a0 == 0 && a1 == 0 && a2 == 0xffff0000) {
			k->family = 2;
			*(__u32 *)&k->addr[0] = a3;
		} else {
			k->family = 10;
			*(__u32 *)&k->addr[0] = a0;
			*(__u32 *)&k->addr[4] = a1;
			*(__u32 *)&k->addr[8] = a2;
			*(__u32 *)&k->addr[12] = a3;
		}
	}
}

// fail_allowed tells whether the destination of ctx is on the fail allow
// list of f: loopback while FAIL_ALLOW_LOCALHOST is set, port 53 of a
// resolver in fail_dns while FAIL_ALLOW_DNS is set.
static __always_inline int fail_allowed(struct bpf_sock_addr *ctx, int v6, struct fail_state *f)
{
	struct dns_resolver k = {};
	int loopback, ok = 0;

	if (!v6)
		loopback = loopback4(ctx->user_ip4);
	else
		loopback = loopback6(ctx);
	if (loopback && (f->allow & FAIL_ALLOW_LOCALHOST))
		ok = 1;
	if (!ok && (f->allow & FAIL_ALLOW_DNS) && host_port(ctx->user_port) == 53) {
		fail_dns_key_of(ctx, v6, &k);
		ok = bpf_map_lookup_elem(&fail_dns, &k) != 0;
	}
	return ok;
}

// fail_verdict is the verdict of the fail map for a connect or send of
// ctx, an IPv6 one when v6: 0 (deny) only when the map says FAIL_CLOSED, the heartbeat was
// written, it is older than FAIL_AFTER, and the destination is not on the
// fail allow list (fail_allowed); 1 (allow) otherwise, also when the
// lookup fails. A heartbeat ahead of the clock counts as fresh.
static __always_inline int fail_verdict(struct bpf_sock_addr *ctx, int v6)
{
	__u32 zero = 0;
	struct fail_state *f = bpf_map_lookup_elem(&fail_map, &zero);
	__u64 beat, now;
	int verdict = 1;

	if (f && f->action == FAIL_CLOSED) {
		beat = f->heartbeat;
		now = bpf_ktime_get_ns();
		if (beat != 0 && now > beat && now - beat > FAIL_AFTER && !fail_allowed(ctx, v6, f))
			verdict = 0;
	}
	return verdict;
}

// port_bit tells whether bitmap holds port, in host byte order. clang
// knows a __u16 shifted right by 3 is below STANDING_PORT_BYTES and drops
// the mask, but an older verifier does not know the port's bounds after
// the byte swap of host_port, and refuses the read as out of range. The
// empty asm hides what clang knows, so the mask stays and gives the
// verifier its bound.
static __always_inline int port_bit(__u8 *bitmap, __u16 port)
{
	__u32 byte = port;

	asm volatile("" : "+r"(byte));
	byte = (byte >> 3) & (STANDING_PORT_BYTES - 1);
	return (bitmap[byte] >> (port & 7)) & 1;
}

// standing_denies tells whether the standing deny map m denies a connection
// to the address of key, of protocol proto, to port. A failed look-up
// denies nothing.
static __always_inline int standing_denies(void *m, void *key, __u8 proto, __u16 port)
{
	struct standing_value *v = bpf_map_lookup_elem(m, key);
	int deny = 0;

	if (v) {
		if (v->all)
			deny = 1;
		else if (proto == IPPROTO_ICMP && v->icmp)
			deny = 1;
		else if (proto == IPPROTO_ICMPV6 && v->icmp6)
			deny = 1;
		else if (proto == IPPROTO_TCP && port_bit(v->tcp, port))
			deny = 1;
		else if (proto == IPPROTO_UDP && port_bit(v->udp, port))
			deny = 1;
	}
	return deny;
}

// standing4_denies tells whether the standing deny map denies a connect or
// send of ctx to an IPv4 address.
static __always_inline int standing4_denies(struct bpf_sock_addr *ctx)
{
	struct standing_key4 k = {.prefixlen = 32};

	*(__u32 *)k.addr = ctx->user_ip4;
	return standing_denies(&standing4, &k, ctx->protocol, host_port(ctx->user_port));
}

// standing6_denies tells whether the standing deny map denies a connect or
// send of ctx to an IPv6 address. An IPv4-mapped address is judged by the
// IPv4 map, as the rules read it.
static __always_inline int standing6_denies(struct bpf_sock_addr *ctx)
{
	struct standing_key4 k4 = {.prefixlen = 32};
	struct standing_key6 k6 = {.prefixlen = 128};
	__u32 a0 = ctx->user_ip6[0], a1 = ctx->user_ip6[1];
	__u32 a2 = ctx->user_ip6[2], a3 = ctx->user_ip6[3];
	__u8 proto = ctx->protocol;
	__u16 port = host_port(ctx->user_port);
	int deny;

	if (a0 == 0 && a1 == 0 && a2 == 0xffff0000) {
		*(__u32 *)k4.addr = a3;
		deny = standing_denies(&standing4, &k4, proto, port);
	} else {
		*(__u32 *)&k6.addr[0] = a0;
		*(__u32 *)&k6.addr[4] = a1;
		*(__u32 *)&k6.addr[8] = a2;
		*(__u32 *)&k6.addr[12] = a3;
		deny = standing_denies(&standing6, &k6, proto, port);
	}
	return deny;
}

// A connect the fail map or the standing deny map denies is recorded, but
// does not become the socket's last connect: it did not happen.
SEC("cgroup/connect4")
int zoyya_connect4(struct bpf_sock_addr *ctx)
{
	struct sock_entry s = {};
	int verdict = fail_verdict(ctx, 0);

	if (standing4_denies(ctx))
		verdict = 0;
	record_v4(&s.last, ctx, CONN_CONNECT);
	if (verdict)
		keep_connect(&s);
	output_conn(&s.last);
	return verdict;
}

SEC("cgroup/connect6")
int zoyya_connect6(struct bpf_sock_addr *ctx)
{
	struct sock_entry s = {};
	int verdict = fail_verdict(ctx, 1);

	if (standing6_denies(ctx))
		verdict = 0;
	record_v6(&s.last, ctx, CONN_CONNECT);
	if (verdict)
		keep_connect(&s);
	output_conn(&s.last);
	return verdict;
}

// output_send puts the send record ev on the ring while the ring is no
// fuller than SEND_ROOM; else it counts the record as skipped, and notes
// when.
static __always_inline void output_send(struct conn_event *ev)
{
	if (bpf_ringbuf_query(&events, BPF_RB_AVAIL_DATA) <= SEND_ROOM) {
		output_conn(ev);
	} else {
		count(&send_skipped, 0);
		stamp_loss();
	}
}

// A send on a connected UDP socket, with no address, runs no send hook:
// the kernel calls it only for a socket that is not connected.
SEC("cgroup/sendmsg4")
int zoyya_sendmsg4(struct bpf_sock_addr *ctx)
{
	struct conn_event ev = {};
	int verdict = fail_verdict(ctx, 0);

	if (standing4_denies(ctx))
		verdict = 0;
	record_v4(&ev, ctx, CONN_SEND);
	output_send(&ev);
	return verdict;
}

SEC("cgroup/sendmsg6")
int zoyya_sendmsg6(struct bpf_sock_addr *ctx)
{
	struct conn_event ev = {};
	int verdict = fail_verdict(ctx, 1);

	if (standing6_denies(ctx))
		verdict = 0;
	record_v6(&ev, ctx, CONN_SEND);
	output_send(&ev);
	return verdict;
}

// The kernel runs the sock_create hook for each socket a program opens,
// and in the network namespace the socket lives in for its whole life.
// Every socket gets its cookie here, so the record of an MPTCP subflow can
// name its MPTCP socket's. Only TCP and UDP sockets get an entry: the
// daemon joins no other kind.
SEC("cgroup/sock_create")
int zoyya_sock_create(struct bpf_sock *ctx)
{
	struct sock_entry s = {};
	__u64 cookie = bpf_get_socket_cookie(ctx);

	if (ctx->protocol == IPPROTO_TCP || ctx->protocol == IPPROTO_UDP) {
		s.netns = bpf_get_netns_cookie(ctx);
		s.created = bpf_ktime_get_boot_ns();
		bpf_map_update_elem(&sock_map, &cookie, &s, BPF_ANY);
	}
	return 1;
}

// A cookie is never used again, so an entry removed here cannot be taken
// for another socket's.
SEC("cgroup/sock_release")
int zoyya_sock_release(struct bpf_sock *ctx)
{
	__u64 cookie = bpf_get_socket_cookie(ctx);
	__u32 zero = 0;
	__u64 *n;
	__u8 one = 1;

	if (ctx->protocol == IPPROTO_UDP)
		bpf_map_update_elem(&udp_released, &cookie, &one, BPF_ANY);
	if (bpf_map_delete_elem(&sock_map, &cookie) != 0 &&
	    (ctx->protocol == IPPROTO_TCP || ctx->protocol == IPPROTO_UDP)) {
		n = bpf_map_lookup_elem(&sock_dropped, &zero);
		if (n)
			*n += 1;
	}
	return 1;
}

// from_resolver tells whether peer, of family, is in dns_resolvers, or the
// filter is off.
static __always_inline int from_resolver(__u16 family, __u8 *peer)
{
	struct dns_resolver r = {};
	__u32 zero = 0, *on = bpf_map_lookup_elem(&dns_filter, &zero);
	int ok = 1;

	if (on && *on == 1) {
		r.family = family;
		if (family == 2)
			__builtin_memcpy(r.addr, peer, 4);
		else
			__builtin_memcpy(r.addr, peer, 16);
		ok = bpf_map_lookup_elem(&dns_resolvers, &r) != 0;
	}
	return ok;
}

// account_of is the entry of the account uid: its own, a new one, or the
// slot of the accounts dns_accounts has no room for. NULL only when a map
// lookup fails.
static __always_inline struct dns_account *account_of(__u32 uid)
{
	struct dns_account fresh = {}, *a;
	__u32 zero = 0;

	a = bpf_map_lookup_elem(&dns_accounts, &uid);
	if (!a) {
		bpf_map_update_elem(&dns_accounts, &uid, &fresh, BPF_NOEXIST);
		a = bpf_map_lookup_elem(&dns_accounts, &uid);
	}
	if (!a)
		a = bpf_map_lookup_elem(&dns_other_accounts, &zero);
	return a;
}

// within_budget tells whether account a, of uid, has room for one more
// record in its window, and counts it; a record past it counts as over.
// A NULL a has no room.
static __always_inline int within_budget(struct dns_account *a, __u32 uid)
{
	__u64 now = bpf_ktime_get_ns(), budget = DNS_RECORDS;
	int ok = 0;

	if (bpf_map_lookup_elem(&dns_big, &uid))
		budget = DNS_RECORDS_BIG;
	if (a) {
		if (now - a->since >= DNS_WINDOW) {
			// A race between CPUs here lets a few records more through.
			a->since = now;
			a->n = 0;
		}
		// The adds return nothing: an add that fetches needs Linux 5.12.
		if (a->n < budget) {
			__sync_fetch_and_add(&a->n, 1);
			ok = 1;
		} else {
			__sync_fetch_and_add(&a->over, 1);
		}
	}
	return ok;
}

// capture copies the DNS message of the packet at skb onto dns_events, when
// the packet goes to port 53 (dir DNS_OUT) or comes from it (DNS_IN), over
// UDP or TCP, as IPv4 that is not a fragment or as IPv6 with no extension
// header. The packet starts at its network header. Every path runs on to
// the one end, with no return before it.
static __always_inline void capture(struct __sk_buff *skb, __u8 dir)
{
	__u8 ip[40] = {}, ports[4] = {}, doff = 0;
	__u8 *peer = 0;
	__u32 l4 = 0, end = 0, off = 0, frag, len;
	__u64 n = 0, cookie = 0;
	__u16 family = 0, port;
	__u8 proto = 0;
	struct dns_event *e;
	struct sock_entry *s = 0;
	struct dns_account *a = 0;
	__u32 uid = 0;

	if (bpf_skb_load_bytes(skb, 0, ip, 20) == 0) {
		if ((ip[0] >> 4) == 4) {
			frag = ((__u32)(ip[6] & 0x3f) << 8) | ip[7];
			if ((ip[0] & 0xf) >= 5 && frag == 0) {
				family = 2;
				proto = ip[9];
				l4 = (ip[0] & 0xf) * 4;
				end = ((__u32)ip[2] << 8) | ip[3];
				peer = dir == DNS_OUT ? &ip[16] : &ip[12];
			}
		} else if ((ip[0] >> 4) == 6 && bpf_skb_load_bytes(skb, 0, ip, 40) == 0) {
			family = 10;
			proto = ip[6];
			l4 = 40;
			end = 40 + (((__u32)ip[4] << 8) | ip[5]);
			peer = dir == DNS_OUT ? &ip[24] : &ip[8];
		}
	}
	if (family && (proto == IPPROTO_UDP || proto == IPPROTO_TCP) && bpf_skb_load_bytes(skb, l4, ports, 4) == 0) {
		port = dir == DNS_OUT ? ((__u16)ports[2] << 8) | ports[3] : ((__u16)ports[0] << 8) | ports[1];
		if (port == DNS_PORT) {
			off = l4 + 8;
			if (proto == IPPROTO_TCP) {
				off = 0;
				if (bpf_skb_load_bytes(skb, l4 + 12, &doff, 1) == 0 && (doff >> 4) >= 5)
					off = l4 + (doff >> 4) * 4;
			}
			if (end > skb->len)
				end = skb->len;
			if (off && end > off)
				n = end - off;
		}
	}
	if (n > 0 && !from_resolver(family, peer)) {
		count(&dns_dropped, DNS_DROP_NOT_RESOLVER);
		n = 0;
	}
	if (n > 0) {
		uid = owner_of(bpf_get_socket_uid(skb));
		a = account_of(uid);
		if (!within_budget(a, uid)) {
			count(&dns_dropped, DNS_DROP_OVER);
			n = 0;
		}
	}
	if (n > 0) {
		e = bpf_ringbuf_reserve(&dns_events, sizeof(*e), 0);
		if (e) {
			cookie = bpf_get_socket_cookie(skb);
			s = bpf_map_lookup_elem(&sock_map, &cookie);
			e->cookie = cookie;
			e->uid = uid;
			e->netns = 0;
			e->owner_start = 0;
			e->owner_tgid = 0;
			e->flags = 0;
			e->pad = 0;
			if (s) {
				if (s->created) {
					e->netns = s->netns;
					e->flags = DNS_CREATED;
				}
				if (s->last.time) {
					e->owner_tgid = s->last.tgid;
					e->owner_start = s->last.start_boottime;
				}
			}
			__builtin_memset(e->addr, 0, sizeof(e->addr));
			if (family == 2)
				__builtin_memcpy(e->addr, peer, 4);
			else
				__builtin_memcpy(e->addr, peer, 16);
			e->port = DNS_PORT;
			e->family = family;
			e->dir = dir;
			e->protocol = proto;
			e->wire_len = n;
			len = n > DNS_DATA ? DNS_DATA : n;
			// The verifier must see the length it is given at least 1 and at
			// most DNS_DATA, on the register that is passed. clang knows len
			// lies in 1 to DNS_DATA here and drops a test it finds redundant,
			// which leaves the verifier with no lower bound (zero is refused).
			// The empty asm hides what clang knows; then ((len - 1) & 2047) + 1,
			// which leaves 1 to 2048 as they are, gives the verifier 1 to 2048
			// by arithmetic, and the clamp gives it at most DNS_DATA.
			asm volatile("" : "+r"(len));
			len = ((len - 1) & 2047) + 1;
			if (len > DNS_DATA)
				len = DNS_DATA;
			e->len = len;
			if (bpf_skb_load_bytes(skb, off, e->data, len) == 0)
				bpf_ringbuf_submit(e, 0);
			else
				bpf_ringbuf_discard(e, 0);
		} else {
			count(&dns_lost, 0);
			if (a)
				__sync_fetch_and_add(&a->full, 1);
		}
	}
}

// icmp_verdict is the verdict of the standing deny map for the outgoing
// packet at skb: 0 (drop) for an ICMP packet over IPv4, or an ICMPv6
// packet over IPv6 with no extension header, to a destination the map
// denies; 1 for every other packet. A ping socket's send runs no sendmsg
// hook, so this is where the map holds for ICMP. For TCP and UDP it reads
// the protocol and goes on.
static __always_inline int icmp_verdict(struct __sk_buff *skb)
{
	struct standing_key4 k4 = {.prefixlen = 32};
	struct standing_key6 k6 = {.prefixlen = 128};
	__u8 ip[40] = {};
	int verdict = 1;

	if (bpf_skb_load_bytes(skb, 0, ip, 20) == 0) {
		if ((ip[0] >> 4) == 4 && ip[9] == IPPROTO_ICMP) {
			__builtin_memcpy(k4.addr, &ip[16], 4);
			if (standing_denies(&standing4, &k4, IPPROTO_ICMP, 0))
				verdict = 0;
		} else if ((ip[0] >> 4) == 6 && ip[6] == IPPROTO_ICMPV6 && bpf_skb_load_bytes(skb, 0, ip, 40) == 0) {
			__builtin_memcpy(k6.addr, &ip[24], 16);
			if (standing_denies(&standing6, &k6, IPPROTO_ICMPV6, 0))
				verdict = 0;
		}
	}
	return verdict;
}

// count_bytes adds the length of the packet at skb to its socket's count
// in sock_bytes: to up when up is set, else to down. A packet costs one
// lookup and one atomic add; only a socket's first packet, or its first
// after the daemon removed its entry, adds the entry and looks it up again.
// The adds return nothing: an add that fetches needs Linux 5.12.
static __always_inline void count_bytes(struct __sk_buff *skb, int up)
{
	struct byte_count fresh = {}, *b;
	__u64 cookie = bpf_get_socket_cookie(skb), len = skb->len;

	b = bpf_map_lookup_elem(&sock_bytes, &cookie);
	if (!b) {
		fresh.uid = bpf_get_socket_uid(skb);
		bpf_map_update_elem(&sock_bytes, &cookie, &fresh, BPF_NOEXIST);
		b = bpf_map_lookup_elem(&sock_bytes, &cookie);
	}
	if (b) {
		if (up)
			__sync_fetch_and_add(&b->up, len);
		else
			__sync_fetch_and_add(&b->down, len);
	}
}

// The egress program counts each packet's bytes, copies DNS messages, and
// drops an ICMP packet the standing deny map denies: a cgroup egress
// program that does not return 1 makes the kernel free the packet. A
// dropped packet is not counted: it never left.
SEC("cgroup_skb/egress")
int zoyya_dns_out(struct __sk_buff *skb)
{
	int verdict = icmp_verdict(skb);

	if (verdict)
		count_bytes(skb, 1);
	capture(skb, DNS_OUT);
	return verdict;
}

SEC("cgroup_skb/ingress")
int zoyya_dns_in(struct __sk_buff *skb)
{
	count_bytes(skb, 0);
	capture(skb, DNS_IN);
	return 1;
}

// The UDP socket iterator runs once for each UDP socket of the network
// namespace of the process that reads it, and once more with no socket at
// the end. It writes each socket the kernel made for itself, with its
// cookie, whether a program marked it or could not, and its encapsulation
// type: rxrpc makes its socket as a tunnel at bind, before any send. The
// daemon decides from these which sockets count as the kernel's own.
SEC("iter/udp")
int zoyya_kernel_udp(struct bpf_iter__udp *ctx)
{
	struct seq_file *seq = ctx->meta->seq;
	struct udp_sock *udp = ctx->udp_sk;
	struct sock *sk;
	struct kernel_udp rec = {};
	__u8 kern = 0;

	if (udp) {
		sk = &udp->inet.sk;
		read_bits(kern, sk, sk_kern_sock);
		if (kern) {
			rec.cookie = bpf_get_socket_cookie(sk);
			read(rec.encap, udp->encap_type);
			if (bpf_sk_storage_get(&kernel_marks, sk, 0, 0))
				rec.flags |= KUDP_MARKED;
			if (bpf_map_lookup_elem(&unmarked, &rec.cookie))
				rec.flags |= KUDP_UNMARKED;
			bpf_seq_write(seq, &rec, sizeof(rec));
		}
	}
	return 0;
}

// likely tells clang that cond is mostly true: it lays the way that skips
// the work as cold, at the end, where the one exit then stays last; even,
// that cond is as likely true as false, for a cold path inside the work.
#define likely(cond) __builtin_expect(!!(cond), 1)
#define even(cond) __builtin_expect_with_probability(!!(cond), 1, 0.5)

// is_resolver tells whether uid is the account of a local resolver.
static __always_inline int is_resolver(__u32 uid)
{
	return bpf_map_lookup_elem(&resolver_uids, &uid) != 0;
}

// send_buffer is where the bytes of the send at msg start, and how many
// follow in that first buffer; NULL when it cannot be read.
static __always_inline void *send_buffer(struct msghdr *msg, __u64 *n)
{
	struct iov_iter *it = &msg->msg_iter;
	const struct iovec *iov = 0;
	void *base = 0;
	__u64 off = 0, len = 0;
	__u8 type = 0;

	read(type, it->iter_type);
	read(off, it->iov_offset);
	if (__builtin_preserve_enum_value(*(enum iter_type *)ITER_UBUF, ENUMVAL_EXISTS) &&
	    type == __builtin_preserve_enum_value(*(enum iter_type *)ITER_UBUF, ENUMVAL_VALUE)) {
		read(base, it->ubuf);
		read(len, it->count);
		off = 0; // the kernel moves ubuf itself as it goes
	} else if (type == __builtin_preserve_enum_value(*(enum iter_type *)ITER_IOVEC, ENUMVAL_VALUE)) {
		if (__builtin_preserve_field_info(it->__iov, FIELD_EXISTS))
			read(iov, it->__iov);
		else
			read(iov, ((struct iov_iter___old *)it)->iov);
		read(base, iov->iov_base);
		read(len, iov->iov_len);
	}
	if (likely(base && len > off)) {
		*n = len - off;
		base += off;
	} else {
		base = 0;
	}
	return base;
}

// The resolver program copies each send on a unix stream between a
// program and a local resolver onto the DNS ring: a request when the
// program at the other end (sk_peer_cred) runs as a resolver, a reply when
// the sender does and the other end does not. The record counts against
// the program's account, so a flood of one account loses only its own
// records. Every path runs on to the one end, with no return before it.
static __always_inline void resolver_send(__u64 *ctx)
{
	struct socket *sock = (struct socket *)ctx[0];
	struct msghdr *msg = (struct msghdr *)ctx[1];
	struct sock *sk = 0, *client = 0, *server = 0;
	const struct cred *cred = 0, *ccred = 0;
	struct resolver_event *e;
	struct dns_account *a = 0;
	struct task_struct *task;
	__u64 stream = 0;
	__u8 head[2] = {};
	__u32 me = (__u32)bpf_get_current_uid_gid(), peer = 0xFFFFFFFF, uid = 0, len;
	__u64 n = 0, wire = (__u64)ctx[2];
	__u8 dir = 0, cut = 0;
	void *buf = 0;

	read(sk, sock->sk);
	read(cred, sk->sk_peer_cred);
	if (cred)
		read(peer, cred->uid.val);
	if (peer != 0xFFFFFFFF && is_resolver(me) && !is_resolver(peer)) {
		dir = RESOLVER_REPLY;
		uid = peer;
		read(client, ((struct unix_sock *)sk)->peer);
		stream = (__u64)client;
	} else if (peer != 0xFFFFFFFF && !is_resolver(me) && is_resolver(peer)) {
		// The request counts as the account the resolver's end holds
		// for the program (sk_peer_cred at connect), as the reply does,
		// not as the sender's uid now: both go to one account.
		dir = RESOLVER_REQUEST;
		client = sk;
		stream = (__u64)client;
		read(server, ((struct unix_sock *)sk)->peer);
		read(ccred, server->sk_peer_cred);
		if (ccred)
			read(uid, ccred->uid.val);
		else
			client = 0;
	}
	if (likely(dir && client && wire > 0)) {
		buf = send_buffer(msg, &n);
		// A reply it cannot find the bytes of goes as a cut record, so the
		// daemon charges it to the program, as it does an unreadable copy.
		if (!buf && dir == RESOLVER_REPLY)
			cut = 1;
		// A reply is a varlink message, a JSON object: a send of the
		// resolver that does not start with {" (its log, its bus) is not
		// copied. No table of streams is kept, so no account can push out
		// another's. One whose start cannot be read goes as a cut record.
		if (buf && dir == RESOLVER_REPLY) {
			if (bpf_probe_read_user(head, sizeof(head), buf) != 0) {
				buf = 0;
				cut = 1;
			} else if (head[0] != '{' || (n > 1 && head[1] != '"')) {
				buf = 0;
			}
		}
	}
	if (likely(buf != 0 || cut)) {
		uid = owner_of(uid);
		a = account_of(uid);
		// even: clang lays a block it takes for cold after the exit.
		if (even(!within_budget(a, uid))) {
			count(&dns_dropped, DNS_DROP_OVER);
			buf = 0;
			cut = 0;
		}
	}
	if (likely(buf != 0 || cut)) {
		e = bpf_ringbuf_reserve(&dns_events, sizeof(*e), 0);
		if (even(e != 0)) {
			e->stream = stream;
			e->uid = uid;
			e->dir = dir;
			e->client_start = 0;
			e->client_tgid = 0;
			__builtin_memset(e->pad, 0, sizeof(e->pad));
			if (dir == RESOLVER_REQUEST) {
				task = (struct task_struct *)bpf_get_current_task();
				e->client_tgid = bpf_get_current_pid_tgid() >> 32;
				e->client_start = leader_start(task);
			}
			e->wire_len = wire > 0xFFFFFFFF ? 0xFFFFFFFF : wire;
			len = n > RESOLVER_DATA ? RESOLVER_DATA : n;
			if (len > wire)
				len = wire;
			// As in capture: the verifier must see 1 to RESOLVER_DATA.
			asm volatile("" : "+r"(len));
			len = ((len - 1) & 4095) + 1;
			if (len > RESOLVER_DATA)
				len = RESOLVER_DATA;
			e->len = len;
			// A send that cannot be read goes as one zero byte of more:
			// a cut reply, which the daemon charges to the program.
			if (cut || bpf_probe_read_user(e->data, len, buf) != 0) {
				e->len = 1;
				e->data[0] = 0;
				if (e->wire_len < 2)
					e->wire_len = 2;
			}
			bpf_ringbuf_submit(e, 0);
		} else {
			count(&dns_lost, 0);
			if (a)
				__sync_fetch_and_add(&a->full, 1);
		}
	}
}

// The body lies in resolver_send, as the DNS programs' lies in capture:
// clang then lays the program's one exit last.
SEC("fentry/unix_stream_sendmsg")
int zoyya_resolver(__u64 *ctx)
{
	resolver_send(ctx);
	return 0;
}

char _license[] SEC("license") = "GPL";
