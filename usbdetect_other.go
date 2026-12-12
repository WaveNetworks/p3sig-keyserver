//go:build !windows

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// removableMounts: mounted removable drives. Linux: /proc/mounts entries on a
// block device whose /sys entry is removable or sits on USB. macOS: /Volumes/*
// except the boot volume.
func removableMounts() []string {
	var out []string
	if runtime.GOOS == "darwin" {
		ents, _ := os.ReadDir("/Volumes")
		for _, e := range ents {
			p := filepath.Join("/Volumes", e.Name())
			if t, err := filepath.EvalSymlinks(p); err == nil && t == "/" {
				continue
			}
			out = append(out, p)
		}
		return out
	}
	out = linuxRemovableMounts()
	if len(out) == 0 && autoMountRemovable() > 0 {
		out = linuxRemovableMounts()
	}
	return out
}

// isRemovableDisk: /sys/block/DISK is removable or sits on USB.
func isRemovableDisk(sysBlock, disk string) bool {
	rem, _ := os.ReadFile(filepath.Join(sysBlock, disk, "removable"))
	link, _ := filepath.EvalSymlinks(filepath.Join(sysBlock, disk))
	return strings.TrimSpace(string(rem)) == "1" || strings.Contains(link, "/usb")
}

func linuxRemovableMounts() []string {
	var out []string
	data, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || !strings.HasPrefix(f[0], "/dev/sd") {
			continue
		}
		disk := strings.TrimRight(strings.TrimPrefix(f[0], "/dev/"), "0123456789")
		if isRemovableDisk("/sys/block", disk) {
			out = append(out, strings.ReplaceAll(f[1], `\040`, " "))
		}
	}
	return out
}

// unmountedRemovable lists /dev/sdXN (or a whole /dev/sdX with no partitions)
// on a removable/USB disk that /proc/mounts (mounts) does not list.
func unmountedRemovable(sysBlock, mounts string) []string {
	mounted := map[string]bool{}
	for _, line := range strings.Split(mounts, "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			mounted[f[0]] = true
		}
	}
	var out []string
	ents, _ := os.ReadDir(sysBlock)
	for _, e := range ents {
		disk := e.Name()
		if !strings.HasPrefix(disk, "sd") || !isRemovableDisk(sysBlock, disk) {
			continue
		}
		if sz, _ := os.ReadFile(filepath.Join(sysBlock, disk, "size")); strings.TrimSpace(string(sz)) == "0" {
			continue // card reader with no card
		}
		var parts []string
		sub, _ := os.ReadDir(filepath.Join(sysBlock, disk))
		for _, p := range sub {
			if strings.HasPrefix(p.Name(), disk) {
				parts = append(parts, p.Name())
			}
		}
		if len(parts) == 0 {
			parts = []string{disk}
		}
		for _, p := range parts {
			if dev := "/dev/" + p; !mounted[dev] {
				out = append(out, dev)
			}
		}
	}
	return out
}

// autoMountRemovable mounts plugged but unmounted removable sticks through
// udisks, as the calling user and without prompting (task #3042). On a box
// with no desktop session nothing automounts, and udisks needs the polkit
// rule the package installs (packaging/50-p3sig-removable.rules: plugdev,
// removable drives only). No sudo, ever. P3SIG_NO_AUTOMOUNT=1 turns it off.
func autoMountRemovable() int {
	if runtime.GOOS != "linux" || os.Getenv("P3SIG_NO_AUTOMOUNT") != "" {
		return 0
	}
	bin, err := exec.LookPath("udisksctl")
	if err != nil {
		return 0
	}
	mounts, _ := os.ReadFile("/proc/mounts")
	n := 0
	for _, dev := range unmountedRemovable("/sys/block", string(mounts)) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		out, err := exec.CommandContext(ctx, bin, "mount", "-b", dev, "--no-user-interaction").CombinedOutput()
		cancel()
		msg := strings.TrimSpace(string(out))
		switch {
		case err == nil:
			n++
			fmt.Fprintln(os.Stderr, msg)
		case strings.Contains(msg, "NotAuthorized") || strings.Contains(msg, "Not authorized"):
			fmt.Fprintf(os.Stderr, "p3sig: not allowed to mount %s: this user needs to be in the plugdev group and p3sig installed from its package or install.sh (they add the mount rule)\n", dev)
		}
		// anything else (no filesystem, already mounted) is not a vault stick: skip quietly
	}
	return n
}
