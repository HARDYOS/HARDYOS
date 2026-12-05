package boot

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/hardyos/hardyos/daemon/internal/sysexec"
)

// FirmwareLabel prefixes the UEFI boot entries HardlineOS creates:
// "HardlineOS" for one boot disk, "HardlineOS (disk N)" for each of several.
const FirmwareLabel = "HardlineOS"

// ourLabel matches exactly the labels HardlineOS makes, and the ones HardyOS
// (0.4.0 and earlier) made before the rename (decision 570). Nothing else
// is ever ours: a person's "HardyOS-USB-rescue" stays.
var ourLabel = regexp.MustCompile(`^(HardlineOS|HardyOS)( \(disk [0-9]{1,2}\))?$`)

// bootNum is an entry's number in efibootmgr's output: exactly four hex
// digits ("BootCurrent:", "BootNext:" and "BootOrder:" aren't entries).
var bootNum = regexp.MustCompile(`^[0-9A-Fa-f]{4}$`)

// espOfEntry finds the GPT partition UUID in an entry's device path:
// HD(<part>,GPT,<uuid>,<start>,<size>).
var espOfEntry = regexp.MustCompile(`HD\([0-9]+,GPT,([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}),`)

// SetFirmwareEntries registers each boot disk with the UEFI firmware, first
// disk first, then removes the entries HardlineOS (or HardyOS) made before.
// An entry counts as ours only with exactly one of our labels and a device
// path on one of our EFI partitions: the disks' own, or former ones (a
// disk just replaced or removed). New entries are made first; old ones go
// only once at least one was made, so a firmware that refuses to add
// entries keeps the ones it has, and the error says so. GRUB also sits at
// the removable path that firmware falls back to, so callers treat an
// error as a warning.
func SetFirmwareEntries(ctx context.Context, env Env, disks []Disk, former []string) error {
	if _, err := os.Stat(env.path("/sys/firmware/efi")); err != nil {
		return nil // booted in BIOS mode: there is no boot entry list
	}
	res, err := env.Runner.Run(ctx, nil, "efibootmgr", "-v")
	if err != nil || res.ExitCode != 0 {
		return fmt.Errorf("efibootmgr couldn't list the firmware's boot entries: %v", firstErr(err, res))
	}
	ours := map[string]bool{}
	for _, d := range disks {
		if d.ESPPartUUID != "" {
			ours[strings.ToLower(d.ESPPartUUID)] = true
		}
	}
	for _, u := range former {
		if u != "" {
			ours[strings.ToLower(u)] = true
		}
	}
	stale := staleEntries(string(res.Stdout), ours)

	// efibootmgr -c puts the new entry first in BootOrder, so add the
	// last disk first and the first disk ends up on top.
	made := 0
	var failed []string
	for i := len(disks) - 1; i >= 0; i-- {
		label := FirmwareLabel
		if len(disks) > 1 {
			label = fmt.Sprintf("%s (disk %d)", FirmwareLabel, i+1)
		}
		r, err := env.Runner.Run(ctx, nil, "efibootmgr", "-q", "-c", "-d", disks[i].ByID, "-p", "2", "-L", label, "-l", `\EFI\BOOT\BOOTX64.EFI`)
		if err != nil || r.ExitCode != 0 {
			failed = append(failed, fmt.Sprintf("%s: %v", disks[i].ByID, firstErr(err, r)))
			continue
		}
		made++
	}
	if made == 0 && len(disks) > 0 {
		return fmt.Errorf("the firmware took no new boot entry, so the old ones were kept (%s)", strings.Join(failed, "; "))
	}
	var errs []error
	for _, num := range stale {
		if r, err := env.Runner.Run(ctx, nil, "efibootmgr", "-q", "-b", num, "-B"); err != nil || r.ExitCode != 0 {
			errs = append(errs, fmt.Errorf("removing old boot entry %s: %v", num, firstErr(err, r)))
		}
	}
	if len(failed) > 0 {
		errs = append(errs, fmt.Errorf("no boot entry for %s", strings.Join(failed, "; ")))
	}
	return errors.Join(errs...)
}

// staleEntries returns the numbers of the entries in `efibootmgr -v`
// output that HardlineOS (or HardyOS) made: one of our exact labels and a
// device path on one of the EFI partitions in ours (lower-case UUIDs).
func staleEntries(out string, ours map[string]bool) []string {
	var nums []string
	for _, line := range strings.Split(out, "\n") {
		// "Boot0003* HardlineOS (disk 1)\tHD(2,GPT,<uuid>,0x800,0x100000)/File(\EFI\BOOT\BOOTX64.EFI)"
		if !strings.HasPrefix(line, "Boot") || len(line) < 10 {
			continue
		}
		num := line[4:8]
		if !bootNum.MatchString(num) || (line[8] != '*' && line[8] != ' ') {
			continue
		}
		label, path, ok := strings.Cut(strings.TrimPrefix(line[9:], " "), "\t")
		if !ok || !ourLabel.MatchString(strings.TrimSpace(label)) {
			continue
		}
		m := espOfEntry.FindStringSubmatch(path)
		if m == nil || !ours[strings.ToLower(m[1])] {
			continue
		}
		nums = append(nums, strings.ToUpper(num))
	}
	return nums
}

// firstErr describes a failed run: the error, or the exit code and the
// first line of stderr (bounded).
func firstErr(err error, r sysexec.Result) string {
	if err != nil {
		return err.Error()
	}
	msg, _, _ := strings.Cut(strings.TrimSpace(string(r.Stderr)), "\n")
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return fmt.Sprintf("exit %d %s", r.ExitCode, msg)
}
