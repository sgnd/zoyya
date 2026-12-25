// Package service puts zoyyad under systemd on Linux: the unit, where the
// files of an install live, and the steps of `zoyya service install`,
// `start` and `uninstall`, the read of zoyyad's own log, and the messages
// zoyyad sends systemd (ready, watchdog). It runs system commands only
// through a System, so a test can stand in for systemd; it holds no
// platform code.
package service

import (
	"strconv"
	"strings"
	"time"

	"github.com/sgnd/zoyya/internal/presence"
)

// UnitName is the name of zoyyad's unit.
const UnitName = "zoyyad.service"

// Where the files of an install live. A package puts the unit and the daemon
// in the system's folders; `zoyya service install` run from an unpacked
// archive copies them to the local folders and writes the unit to /etc.
const (
	PackagedUnit   = "/usr/lib/systemd/system/" + UnitName
	PackagedDaemon = "/usr/libexec/zoyya/zoyyad"
	LocalUnit      = "/etc/systemd/system/" + UnitName
	LocalDaemon    = "/usr/local/libexec/zoyya/zoyyad"
	LocalCommand   = "/usr/local/bin/zoyya"
	// The polkit action of the person check (internal/presence): a package
	// puts it where every polkit reads actions; an install from an archive
	// puts it in the local folder, which polkit reads from version 126.
	PackagedPolicy = "/usr/share/polkit-1/actions/" + presence.PolicyFile
	LocalPolicy    = "/usr/local/share/polkit-1/actions/" + presence.PolicyFile
)

// The folders of zoyyad's data: the config, the state (log, last good
// copies) and the socket's. `service uninstall` without --keep-data removes
// them; no other path is ever removed as data.
var DataFolders = []string{"/etc/zoyya", "/var/lib/zoyya", "/run/zoyya"}

// PinFolder is where zoyyad pins its eBPF programs and maps. The pins keep
// the programs attached after zoyyad ends, so they are not data: `service
// uninstall` removes them also with --keep-data, which detaches the
// programs.
const PinFolder = "/sys/fs/bpf/zoyya"

// QueueTable is the name of zoyyad's nft table, `inet zoyya`, which sends
// each new outgoing flow to zoyyad's queue. zoyyad adds it once it listens
// on the queue and removes it on a clean stop; `service uninstall` removes
// one a crash left behind. In silent-allow its queue rules have the bypass
// flag, so a table left with no zoyyad delays nothing; in a strict mode it
// stays when zoyyad stops while its unit is enabled, and holds the mode.
const QueueTable = "zoyya"

// archiveMark is the first line of a unit `service install` wrote from an
// archive: `service uninstall` removes the local files only under it.
const archiveMark = "# Written by zoyya service install from an archive; zoyya service uninstall removes it."

// WatchdogTimeout is the unit's WatchdogSec: how long zoyyad may go without
// a ping once it is ready before systemd restarts it.
const WatchdogTimeout = 10 * time.Second

// StartTimeout is the unit's TimeoutStartSec. systemd runs the watchdog only
// once the start completed, so this is the limit while zoyyad waits for its
// sensor to hold the fail state; it outlasts that wait (30 s) with room.
const StartTimeout = 60 * time.Second

// Unit is the unit of zoyyad that runs the daemon at path.
//
// zoyyad runs as root with five capabilities (the Linux sensor design,
// section 5): load programs and maps (CAP_BPF), the kernel reads and
// tracepoints (CAP_PERFMON), the nftables table, the queue and the cgroup
// programs (CAP_NET_ADMIN), /proc/<pid>/exe of every account and
// /proc/1/root (CAP_SYS_PTRACE), and hashing executables their mode does not
// let root read without it (CAP_DAC_READ_SEARCH). It starts before the
// network is set up (network-pre.target), so it orders itself and needs no
// default dependencies; it stops before the system shuts down. It tells
// systemd when it is ready and pings the watchdog. A clean exit, which
// `zoyya service stop` makes, is not restarted; a crash, a kill or a missed
// watchdog ping is. The file system is read-only to it but for its own three
// folders, which systemd makes, root-owned, at each start; /sys, where the
// pins live, stays writable under ProtectSystem=strict.
func Unit(path string) string {
	return strings.Join([]string{
		"[Unit]",
		"Description=zoyya daemon: per-program firewall and network monitor",
		"Documentation=https://github.com/sgnd/zoyya",
		"DefaultDependencies=no",
		"Wants=network-pre.target",
		"Before=network-pre.target shutdown.target",
		"After=local-fs.target sys-fs-bpf.mount",
		"Conflicts=shutdown.target",
		"",
		"[Service]",
		"Type=notify",
		"ExecStart=" + path,
		"Restart=on-failure",
		"TimeoutStartSec=" + seconds(StartTimeout),
		"WatchdogSec=" + seconds(WatchdogTimeout),
		"CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_NET_ADMIN CAP_SYS_PTRACE CAP_DAC_READ_SEARCH",
		"AmbientCapabilities=",
		"NoNewPrivileges=yes",
		"LimitMEMLOCK=infinity",
		"ProtectSystem=strict",
		"ProtectHome=read-only",
		"ConfigurationDirectory=zoyya",
		"ConfigurationDirectoryMode=0755",
		"StateDirectory=zoyya",
		"StateDirectoryMode=0700",
		"RuntimeDirectory=zoyya",
		"RuntimeDirectoryMode=0755",
		"",
		"[Install]",
		"WantedBy=multi-user.target",
		"",
	}, "\n")
}

// seconds is d in the unit's form, whole seconds: "60s".
func seconds(d time.Duration) string { return strconv.Itoa(int(d/time.Second)) + "s" }

// archiveUnit is the unit `service install` writes from an archive.
func archiveUnit() string { return archiveMark + "\n" + Unit(LocalDaemon) }
