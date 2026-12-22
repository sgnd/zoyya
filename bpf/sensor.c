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
// last connect on it, which the connect programs write. They never deny:
// every program has one exit, and the exit of a connect, send or socket
// program returns 1 (allow). A process program's exit returns 0, the value
// the kernel ignores there.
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

// The context of a cgroup sock program (struct bpf_sock of the kernel's
// BPF interface), up to the last field read here.
struct bpf_sock {
	__u32 bound_dev_if;
	__u32 family;
	__u32 type;
	__u32 protocol;
};

// The IP protocols of the sockets the sock map holds.
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17

// The context of a raw tracepoint program: the tracepoint's arguments.
// sched_process_fork passes (parent, child).
struct bpf_raw_tracepoint_args {
	__u64 args[2];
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

// The helpers used, by their number in the kernel's list.
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)2;
static long (*bpf_map_delete_elem)(void *map, const void *key) = (void *)3;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static __u64 (*bpf_get_current_uid_gid)(void) = (void *)15;
static long (*bpf_get_current_comm)(void *buf, __u32 size) = (void *)16;
static __u64 (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_current_task_under_cgroup)(void *map, __u32 index) = (void *)37;
static __u64 (*bpf_get_socket_cookie)(void *ctx) = (void *)46;
static __u64 (*bpf_get_current_cgroup_id)(void) = (void *)80;
static long (*bpf_probe_read_kernel)(void *dst, __u32 size, const void *src) = (void *)113;
static __u64 (*bpf_get_netns_cookie)(void *ctx) = (void *)122;
static __u64 (*bpf_ktime_get_boot_ns)(void) = (void *)125;
static long (*bpf_ringbuf_output)(void *ringbuf, void *data, __u64 size, __u64 flags) = (void *)130;
static __u64 (*bpf_ringbuf_query)(void *ringbuf, __u64 flags) = (void *)134;

// read copies a kernel field, found by CO-RE, and returns 0 when it could.
// On a fault (a NULL pointer on the way, for a task without memory) the
// helper zeroes dst.
#define read(dst, src) \
	bpf_probe_read_kernel(&(dst), sizeof(dst), __builtin_preserve_access_index(&(src)))

#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define BPF_MAP_TYPE_CGROUP_ARRAY 8
#define BPF_MAP_TYPE_LRU_HASH 9
#define BPF_MAP_TYPE_RINGBUF 27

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

// The flags of a connect record.
#define CONN_NO_EXEC_RECORD 1 // the process has no exec entry
#define CONN_EXE_CHANGED 2    // its executable is not the one of its exec entry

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
	__u32 flags;          // CONN_NO_EXEC_RECORD, CONN_EXE_CHANGED
	__u32 kind;           // CONN_CONNECT or CONN_SEND
	__u32 pad;
};

// The sock map holds this many sockets. An LRU: when it is full, the
// socket used least recently loses its entry, and the daemon then knows
// nothing of it, which makes its program unknown.
#define SOCK_MAP_SIZE 65536

// sock_entry is what the sock map holds of one socket.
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

// count adds one to slot of the per-CPU count map.
static __always_inline void count(void *map, __u32 slot)
{
	__u64 *n = bpf_map_lookup_elem(map, &slot);

	if (n)
		__sync_fetch_and_add(n, 1);
}

// file_identity reads the device and inode of f, the way every program
// records a file. A NULL f gives zeroes.
static __always_inline void file_identity(struct file *f, __u32 *dev, __u64 *ino)
{
	struct inode *in = 0;
	struct super_block *sb = 0;

	read(in, f->f_inode);
	read(*ino, in->i_ino);
	read(sb, in->i_sb);
	read(*dev, sb->s_dev);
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
}

// record_v4 fills in ev one connect or send to an IPv4 address.
static __always_inline void record_v4(struct conn_event *ev, struct bpf_sock_addr *ctx, __u32 kind)
{
	record_process(ev, ctx, kind);
	ev->family = 2;
	ev->protocol = ctx->protocol;
	ev->port = ctx->user_port;
	*(__u32 *)&ev->addr[0] = ctx->user_ip4;
}

// record_v6 fills in ev one connect or send to an IPv6 address.
static __always_inline void record_v6(struct conn_event *ev, struct bpf_sock_addr *ctx, __u32 kind)
{
	record_process(ev, ctx, kind);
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

SEC("cgroup/connect4")
int zoyya_connect4(struct bpf_sock_addr *ctx)
{
	struct sock_entry s = {};

	record_v4(&s.last, ctx, CONN_CONNECT);
	keep_connect(&s);
	output(&s.last, sizeof(s.last), &conn_lost);
	return 1;
}

SEC("cgroup/connect6")
int zoyya_connect6(struct bpf_sock_addr *ctx)
{
	struct sock_entry s = {};

	record_v6(&s.last, ctx, CONN_CONNECT);
	keep_connect(&s);
	output(&s.last, sizeof(s.last), &conn_lost);
	return 1;
}

// output_send puts the send record ev on the ring while the ring is no
// fuller than SEND_ROOM; else it counts the record as skipped.
static __always_inline void output_send(struct conn_event *ev)
{
	if (bpf_ringbuf_query(&events, BPF_RB_AVAIL_DATA) <= SEND_ROOM)
		output(ev, sizeof(*ev), &conn_lost);
	else
		count(&send_skipped, 0);
}

// A send on a connected UDP socket, with no address, runs no send hook:
// the kernel calls it only for a socket that is not connected.
SEC("cgroup/sendmsg4")
int zoyya_sendmsg4(struct bpf_sock_addr *ctx)
{
	struct conn_event ev = {};

	record_v4(&ev, ctx, CONN_SEND);
	output_send(&ev);
	return 1;
}

SEC("cgroup/sendmsg6")
int zoyya_sendmsg6(struct bpf_sock_addr *ctx)
{
	struct conn_event ev = {};

	record_v6(&ev, ctx, CONN_SEND);
	output_send(&ev);
	return 1;
}

// The kernel runs the sock_create hook for each socket a program opens,
// and in the network namespace the socket lives in for its whole life.
// Only TCP and UDP sockets get an entry: the daemon joins no other kind.
SEC("cgroup/sock_create")
int zoyya_sock_create(struct bpf_sock *ctx)
{
	struct sock_entry s = {};
	__u64 cookie;

	if (ctx->protocol == IPPROTO_TCP || ctx->protocol == IPPROTO_UDP) {
		cookie = bpf_get_socket_cookie(ctx);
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

	bpf_map_delete_elem(&sock_map, &cookie);
	return 1;
}

char _license[] SEC("license") = "GPL";
