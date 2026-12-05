package priv

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hardyos/hardyos/daemon/internal/boot"
	"github.com/hardyos/hardyos/daemon/internal/sysexec"
)

const (
	efiBoot1 = "11111111-0000-4000-8000-000000000001"
	efiBoot2 = "22222222-0000-4000-8000-000000000002"
)

// efiBootEnv is bootEnv on a UEFI machine whose firmware lists one entry per
// boot disk, and whose boot.json records real partition UUIDs.
func efiBootEnv(t *testing.T, disks []boot.Disk) (*bootOps, *sysexec.Fake, string) {
	t.Helper()
	b, f, cfgPath := bootEnv(t)
	if err := os.MkdirAll(filepath.Join(b.root, "sys/firmware/efi"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := (&boot.Config{Pool: "rpool", Disks: disks}).Save(cfgPath); err != nil {
		t.Fatal(err)
	}
	f.On("efibootmgr -v", "BootCurrent: 0001\nBootOrder: 0001,0002,0003\n"+
		"Boot0001* HardlineOS (disk 1)\tHD(2,GPT,"+efiBoot1+",0x800,0x200000)/File(\\EFI\\BOOT\\BOOTX64.EFI)\n"+
		"Boot0002* HardyOS (disk 2)\tHD(2,GPT,"+efiBoot2+",0x800,0x200000)/File(\\EFI\\BOOT\\BOOTX64.EFI)\n"+
		"Boot0003* HardyOS-USB-rescue\tHD(1,GPT,"+efiBoot2+",0x800,0x200000)/File(\\EFI\\rescue.efi)\n")
	return b, f, cfgPath
}

var bothBootDisks = []boot.Disk{{ByID: "/dev/disk/by-id/nvme-BOOT1", ESPPartUUID: efiBoot1}, {ByID: "/dev/disk/by-id/nvme-BOOT2", ESPPartUUID: efiBoot2}}

// The detached disk's partition is passed on as a former one, so its old
// entry goes once the remaining disk has its new one.
func TestBootDetachRemovesTheDetachedDisksEntry(t *testing.T) {
	b, f, _ := efiBootEnv(t, bothBootDisks)
	f.OnPrefix("efibootmgr -q ", sysexec.Result{})
	res, err := b.detach(context.Background(), BootDetachArgs{Device: "1234567890123456789"})
	if err != nil {
		t.Fatal(err)
	}
	r := res.(BootResult)
	if r.State != "DEGRADED" || len(r.Warnings) != 0 {
		t.Fatalf("result = %+v", r)
	}
	lines := strings.Join(f.Lines(), "\n")
	create := strings.Index(lines, `efibootmgr -q -c -d /dev/disk/by-id/nvme-BOOT1 -p 2 -L HardlineOS -l`)
	if create < 0 || strings.Contains(lines, "-d /dev/disk/by-id/nvme-BOOT2") {
		t.Fatalf("expected one entry, for the remaining disk:\n%s", lines)
	}
	for _, num := range []string{"0001", "0002"} {
		if i := strings.Index(lines, "efibootmgr -q -b "+num+" -B"); i < create {
			t.Errorf("entry %s not removed after the new one was made:\n%s", num, lines)
		}
	}
	if strings.Contains(lines, "efibootmgr -q -b 0003") {
		t.Error("removed a person's own entry")
	}
}

// The replaced disk's partition is a former one too.
func TestBootReplacePassesTheOldDisksPartition(t *testing.T) {
	b, f, _ := efiBootEnv(t, bothBootDisks)
	f.OnPrefix("efibootmgr -q ", sysexec.Result{})
	if _, err := b.replace(context.Background(), BootReplaceArgs{Old: "1234567890123456789", Disk: "/dev/disk/by-id/ata-NEW_sda", ConfirmWipe: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(f.Lines(), "\n"), "efibootmgr -q -b 0002 -B") {
		t.Fatalf("the replaced disk's entry stayed:\n%s", strings.Join(f.Lines(), "\n"))
	}
}

// Firmware that takes no entry keeps the old ones, and the job hears of it
// as a warning.
func TestBootFirmwareFailureIsAWarning(t *testing.T) {
	b, f, _ := efiBootEnv(t, bothBootDisks)
	f.OnPrefix("efibootmgr -q -c ", sysexec.Result{ExitCode: 5, Stderr: []byte("Could not prepare Boot variable: No space left on device")})
	f.OnPrefix("efibootmgr -q -b ", sysexec.Result{})
	res, err := b.attach(context.Background(), BootAttachArgs{Disk: "/dev/disk/by-id/ata-NEW_sda", ConfirmWipe: true})
	if err != nil {
		t.Fatal(err)
	}
	r := res.(BootResult)
	if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "UEFI boot entries") || !strings.Contains(r.Warnings[0], "No space left") {
		t.Fatalf("warnings = %q", r.Warnings)
	}
	if strings.Contains(strings.Join(f.Lines(), "\n"), " -B") {
		t.Fatal("removed entries although none was made")
	}
}

// Review of #60, Low 4: the boot configuration never ends up empty.
func TestBootDetachKeepsADiskInTheConfig(t *testing.T) {
	b, f, cfgPath := efiBootEnv(t, []boot.Disk{{ByID: "/dev/disk/by-id/nvme-BOOT2", ESPPartUUID: efiBoot2}})
	if _, err := b.detach(context.Background(), BootDetachArgs{Device: "1234567890123456789"}); err == nil || !strings.Contains(err.Error(), "only disk in the boot configuration") {
		t.Fatalf("err = %v", err)
	}
	for _, l := range f.Lines() {
		if strings.HasPrefix(l, "zpool detach") || strings.HasPrefix(l, "efibootmgr") {
			t.Fatalf("ran %q before refusing", l)
		}
	}
	if cfg, _ := boot.LoadConfig(cfgPath); len(cfg.Disks) != 1 {
		t.Fatalf("boot config = %+v", cfg)
	}
}
