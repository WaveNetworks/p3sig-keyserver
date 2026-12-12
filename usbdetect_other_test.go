//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// task #3042: a plugged stick that nothing mounted is found for udisks to mount.
func TestUnmountedRemovable(t *testing.T) {
	sys := t.TempDir()
	mk := func(disk, removable, size string, parts ...string) {
		d := filepath.Join(sys, disk)
		os.MkdirAll(d, 0o755)
		os.WriteFile(filepath.Join(d, "removable"), []byte(removable+"\n"), 0o644)
		os.WriteFile(filepath.Join(d, "size"), []byte(size+"\n"), 0o644)
		for _, p := range parts {
			os.MkdirAll(filepath.Join(d, p), 0o755)
		}
		os.MkdirAll(filepath.Join(d, "queue"), 0o755)
	}
	mk("sda", "0", "1000", "sda1", "sda2") // internal disk: never touched
	mk("sdb", "1", "1000", "sdb1")         // DAILY, already mounted
	mk("sdc", "1", "1000", "sdc1")         // SAFE, plugged, not mounted
	mk("sdd", "1", "1000")                 // superfloppy (no partition table)
	mk("sde", "1", "0")                    // empty card reader slot
	mounts := "/dev/sda2 / ext4 rw 0 0\n/dev/sdb1 /media/u/P3SIG-DAILY vfat rw 0 0\n"
	got := unmountedRemovable(sys, mounts)
	want := []string{"/dev/sdc1", "/dev/sdd"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}
