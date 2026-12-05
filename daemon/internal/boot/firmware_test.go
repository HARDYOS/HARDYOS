package boot

import (
	"reflect"
	"testing"
)

// Entries from before the rename (decision 570) are replaced too, so an
// upgraded server doesn't keep a stale "HardyOS" entry next to the new one.
func TestStaleEntriesIncludeLegacyName(t *testing.T) {
	out := "BootCurrent: 0001\nBootOrder: 0004,0005,0001,0006\n" +
		"Boot0001* UEFI QEMU DVD-ROM\tPciRoot(0x0)\n" +
		"Boot0004* HardyOS (disk 1)\tHD(2,GPT,a)\n" +
		"Boot0005  HardlineOS (disk 2)\tHD(2,GPT,b)\n" +
		"Boot0006* Hardy's other OS\tHD(1,GPT,c)\n"
	if got := staleEntries(out); !reflect.DeepEqual(got, []string{"0004", "0005"}) {
		t.Fatalf("staleEntries = %v, want [0004 0005]", got)
	}
}
