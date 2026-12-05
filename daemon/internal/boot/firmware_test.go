package boot

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hardyos/hardyos/daemon/internal/sysexec"
)

const (
	espA     = "aaaaaaaa-0000-4000-8000-000000000001"
	espB     = "aaaaaaaa-0000-4000-8000-000000000002"
	espOld   = "aaaaaaaa-0000-4000-8000-0000000000ff" // a disk just replaced
	espOther = "cccccccc-0000-4000-8000-000000000003" // another OS's disk
)

func entry(num, active, label, uuid string) string {
	return "Boot" + num + active + " " + label + "\tHD(2,GPT," + uuid + ",0x800,0x200000)/File(\\EFI\\BOOT\\BOOTX64.EFI)\n"
}

// Typical `efibootmgr -v` output: header lines that start with "Boot" but
// aren't entries, the entry we booted from, and entries of all kinds.
var listing = "BootCurrent: 0004\nBootNext: 0006\nTimeout: 1 seconds\nBootOrder: 0004,0005,0006,0001,000A,000B,000C,000D\n" +
	"Boot0001* UEFI QEMU DVD-ROM QM00003 \tPciRoot(0x0)/Pci(0x1,0x1)/Ata(0,0,0)\n" +
	entry("0004", "*", "HardlineOS (disk 1)", espA) + // BootCurrent: still replaced
	entry("0005", "*", "HardyOS (disk 2)", strings.ToUpper(espB)) + // 0.4.0's label, upper-case UUID
	entry("0006", " ", "HardyOS", espOld) + // inactive, on a disk taken out of the mirror
	entry("000A", "*", "HardyOS-USB-rescue", espA) + // a person's own entry, our prefix
	entry("000B", "*", "HardlineOS (disk 1)", espOther) + // our label on another disk
	entry("000C", "*", "hardlineos", espA) + // not our exact label
	entry("000D", "*", "HardlineOS (disk 1) old", espA) +
	// "HD(" inside a file name isn't a device path node.
	"Boot000E* HardlineOS\tPciRoot(0x0)/File(\\HD(2,GPT," + espA + ",0x1,0x1)\\x.efi)\n" +
	"Boot00G1* HardlineOS\tHD(2,GPT," + espA + ",0x800,0x200000)\n" + // not a boot number
	"Boot0007* HardlineOS\n" // no device path: can't be checked, so not ours

func ours() map[string]bool {
	return map[string]bool{espA: true, espB: true, espOld: true}
}

func TestStaleEntriesExactLabelsOnOurDisks(t *testing.T) {
	got := staleEntries(listing, ours())
	if want := []fwEntry{{"0004", espA}, {"0005", espB}, {"0006", espOld}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("staleEntries = %v, want %v", got, want)
	}
}

func TestStaleEntriesWithoutVerboseOutput(t *testing.T) {
	// Plain `efibootmgr` has no device paths: nothing can be proven ours.
	plain := "BootCurrent: 0004\nBootOrder: 0004\nBoot0004* HardlineOS (disk 1)\n"
	if got := staleEntries(plain, ours()); len(got) != 0 {
		t.Fatalf("staleEntries = %v, want none", got)
	}
}

func efiEnv(t *testing.T, f *sysexec.Fake) Env {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sys/firmware/efi"), 0o755); err != nil {
		t.Fatal(err)
	}
	return Env{Runner: f, Root: root}
}

var twoDisks = []Disk{{ByID: "/dev/disk/by-id/nvme-a", ESPPartUUID: espA}, {ByID: "/dev/disk/by-id/nvme-b", ESPPartUUID: espB}}

func TestSetFirmwareEntriesCreatesThenRemoves(t *testing.T) {
	f := &sysexec.Fake{}
	f.On("efibootmgr -v", listing)
	f.OnPrefix("efibootmgr -q ", sysexec.Result{})
	if err := SetFirmwareEntries(context.Background(), efiEnv(t, f), twoDisks, []string{espOld}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"efibootmgr -v",
		`efibootmgr -q -c -d /dev/disk/by-id/nvme-b -p 2 -L HardlineOS (disk 2) -l \EFI\BOOT\BOOTX64.EFI`,
		`efibootmgr -q -c -d /dev/disk/by-id/nvme-a -p 2 -L HardlineOS (disk 1) -l \EFI\BOOT\BOOTX64.EFI`,
		"efibootmgr -q -b 0004 -B",
		"efibootmgr -q -b 0005 -B",
		"efibootmgr -q -b 0006 -B",
	}
	if got := f.Lines(); !reflect.DeepEqual(got, want) {
		t.Fatalf("commands:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestSetFirmwareEntriesKeepsOldWhenNoneCanBeMade(t *testing.T) {
	f := &sysexec.Fake{}
	f.On("efibootmgr -v", listing)
	f.OnPrefix("efibootmgr -q -c ", sysexec.Result{ExitCode: 5, Stderr: []byte("Could not prepare Boot variable: No space left on device\n")})
	f.OnPrefix("efibootmgr -q -b ", sysexec.Result{})
	err := SetFirmwareEntries(context.Background(), efiEnv(t, f), twoDisks, nil)
	if err == nil || !strings.Contains(err.Error(), "old ones were kept") || !strings.Contains(err.Error(), "No space left") {
		t.Fatalf("err = %v, want the create failure", err)
	}
	for _, l := range f.Lines() {
		if strings.Contains(l, " -B") {
			t.Fatalf("removed an entry although no new one was made: %s", l)
		}
	}
}

// Make before break per partition (review of #60, Low 3): disk 2's create
// fails, so its old entry stays; disk 1's is replaced, and a former disk's
// entry goes because another entry was made.
func TestSetFirmwareEntriesPartialCreateKeepsThatDisksEntry(t *testing.T) {
	f := &sysexec.Fake{}
	f.On("efibootmgr -v", listing)
	f.OnResult(`efibootmgr -q -c -d /dev/disk/by-id/nvme-b -p 2 -L HardlineOS (disk 2) -l \EFI\BOOT\BOOTX64.EFI`, sysexec.Result{ExitCode: 1})
	f.OnPrefix("efibootmgr -q ", sysexec.Result{})
	err := SetFirmwareEntries(context.Background(), efiEnv(t, f), twoDisks, []string{espOld})
	if err == nil || !strings.Contains(err.Error(), "nvme-b") {
		t.Fatalf("err = %v, want the failed disk named", err)
	}
	lines := strings.Join(f.Lines(), "\n")
	if !strings.Contains(lines, "efibootmgr -q -b 0004 -B") || !strings.Contains(lines, "efibootmgr -q -b 0006 -B") {
		t.Fatalf("disk 1's and the former disk's old entries must go:\n%s", lines)
	}
	if strings.Contains(lines, "efibootmgr -q -b 0005 -B") {
		t.Fatal("removed disk 2's old entry although its new one failed")
	}
}

// Review of #60, Low 4: an empty disk list removes nothing.
func TestSetFirmwareEntriesNoDisks(t *testing.T) {
	f := &sysexec.Fake{}
	f.On("efibootmgr -v", listing)
	f.OnPrefix("efibootmgr -q ", sysexec.Result{})
	if err := SetFirmwareEntries(context.Background(), efiEnv(t, f), nil, []string{espA, espB, espOld}); err == nil {
		t.Fatal("want an error")
	}
	if got := f.Lines(); len(got) != 0 {
		t.Fatalf("ran %v with no disks", got)
	}
}

// A disk without a recorded partition UUID still gets its entry, but its
// success proves nothing about other partitions.
func TestSetFirmwareEntriesDiskWithoutUUID(t *testing.T) {
	f := &sysexec.Fake{}
	f.On("efibootmgr -v", listing)
	f.OnPrefix("efibootmgr -q ", sysexec.Result{})
	disks := []Disk{{ByID: "/dev/disk/by-id/nvme-a", ESPPartUUID: espA}, {ByID: "/dev/disk/by-id/nvme-x"}}
	f.OnResult(`efibootmgr -q -c -d /dev/disk/by-id/nvme-a -p 2 -L HardlineOS (disk 1) -l \EFI\BOOT\BOOTX64.EFI`, sysexec.Result{ExitCode: 1})
	_ = SetFirmwareEntries(context.Background(), efiEnv(t, f), disks, nil)
	if strings.Contains(strings.Join(f.Lines(), "\n"), " -B") {
		t.Fatalf("removed an entry whose partition got no new one: %v", f.Lines())
	}
}

func TestSetFirmwareEntriesListFailureChangesNothing(t *testing.T) {
	f := &sysexec.Fake{}
	f.OnResult("efibootmgr -v", sysexec.Result{ExitCode: 2, Stderr: []byte("EFI variables are not supported on this system.")})
	if err := SetFirmwareEntries(context.Background(), efiEnv(t, f), twoDisks, nil); err == nil {
		t.Fatal("want an error")
	}
	if got := f.Lines(); len(got) != 1 {
		t.Fatalf("ran %v after the list failed", got)
	}
}

func TestSetFirmwareEntriesBIOS(t *testing.T) {
	f := &sysexec.Fake{}
	if err := SetFirmwareEntries(context.Background(), Env{Runner: f, Root: t.TempDir()}, twoDisks, nil); err != nil || len(f.Lines()) != 0 {
		t.Fatalf("BIOS boot: err %v, ran %v", err, f.Lines())
	}
}
