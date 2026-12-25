package service

import (
	"flag"
	"os"
	"slices"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "write packaging/zoyyad.service from Unit")

// packagedUnitFile is the unit the packages ship, made from Unit.
const packagedUnitFile = "../../packaging/zoyyad.service"

// The packages ship the unit Unit makes. `go test ./internal/service -run
// TestPackagedUnitIsTheUnit -update` writes it again after a change.
func TestPackagedUnitIsTheUnit(t *testing.T) {
	want := Unit(PackagedDaemon)
	if *update {
		if err := os.WriteFile(packagedUnitFile, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(packagedUnitFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("%s is not the unit Unit makes; run this test with -update", packagedUnitFile)
	}
}

// The lines the Linux sensor design (section 5) and step 5 decide. Each is
// checked again on a real systemd in CI (packaging/rehearse.sh).
func TestUnitHoldsTheDecidedLines(t *testing.T) {
	lines := strings.Split(Unit("/x/zoyyad"), "\n")
	for _, want := range []string{
		"Type=notify",
		"ExecStart=/x/zoyyad",
		"Restart=on-failure",
		"TimeoutStartSec=60s",
		"WatchdogSec=10s",
		"CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_NET_ADMIN CAP_SYS_PTRACE CAP_DAC_READ_SEARCH",
		"AmbientCapabilities=",
		"NoNewPrivileges=yes",
		"LimitMEMLOCK=infinity",
		"ProtectSystem=strict",
		"ProtectHome=read-only",
		"DefaultDependencies=no",
		"Before=network-pre.target shutdown.target",
		"Conflicts=shutdown.target",
		"StateDirectoryMode=0700",
		"WantedBy=multi-user.target",
	} {
		if !slices.Contains(lines, want) {
			t.Errorf("the unit has no line %q", want)
		}
	}
	for _, never := range []string{"Restart=always", "CAP_SYS_ADMIN", "User=", "ReadWritePaths="} {
		if strings.Contains(Unit("/x/zoyyad"), never) {
			t.Errorf("the unit has %q", never)
		}
	}
}

func TestArchiveUnitIsMarkedAndRunsTheLocalDaemon(t *testing.T) {
	u := archiveUnit()
	if !strings.HasPrefix(u, archiveMark+"\n") || !strings.HasSuffix(u, Unit(LocalDaemon)) {
		t.Fatalf("archive unit:\n%s", u)
	}
}
