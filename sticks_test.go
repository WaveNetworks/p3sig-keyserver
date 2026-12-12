package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// resetRun clears the per-run passphrase and key caches (a real run is one process).
func resetRun(t *testing.T) {
	reset := func() {
		stickPass = nil
		rootKeyCache = map[string]ed25519.PrivateKey{}
		usbKeyCache = map[string]ed25519.PrivateKey{}
	}
	reset()
	t.Cleanup(reset)
}

// One passphrase, one run (owner 12-12): root init with both sticks plugged writes
// the root to both, locked with the sticks' passphrase; running it again copies,
// never makes a second root.
func TestRootInitBothSticksOnePassphrase(t *testing.T) {
	root := t.TempDir()
	daily := filepath.Join(root, "P3SIG-DAILY")
	safe := filepath.Join(root, "P3SIG-SAFE")
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	fast := Argon2Params{MemKiB: 64, Time: 1, Par: 1}
	for _, d := range []string{daily, safe} {
		os.MkdirAll(d, 0o700)
		if err := storeOnUSB(d, k, []byte("one-pass-123"), fast); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("P3SIG_PASSPHRASE", "one-pass-123")
	resetRun(t)
	if err := cmdRootInit(map[string]string{"daily": daily, "safe": safe}); err != nil {
		t.Fatal(err)
	}
	a, err := readRootFile(filepath.Join(daily, usbDir, rootKeyFile), []byte("one-pass-123"))
	if err != nil {
		t.Fatalf("DAILY root does not open with the sticks' passphrase: %v", err)
	}
	b, err := readRootFile(filepath.Join(safe, usbDir, rootKeyFile), []byte("one-pass-123"))
	if err != nil || !a.Equal(b) {
		t.Fatalf("SAFE root: %v (same=%v)", err, err == nil && a.Equal(b))
	}
	if a.Equal(k) {
		t.Fatal("the root must be its own key, not the vault key")
	}
	// Again (e.g. after the second stick was plugged): copies, never a new root.
	os.Remove(filepath.Join(safe, usbDir, rootKeyFile))
	resetRun(t)
	if err := cmdRootInit(map[string]string{"daily": daily, "safe": safe}); err != nil {
		t.Fatal(err)
	}
	c, err := readRootFile(filepath.Join(safe, usbDir, rootKeyFile), []byte("one-pass-123"))
	if err != nil || !c.Equal(a) {
		t.Fatalf("re-run made a different root or failed: %v", err)
	}
}

func TestSameKeySticksNeedNoQuestion(t *testing.T) {
	root := t.TempDir()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	fast := Argon2Params{MemKiB: 64, Time: 1, Par: 1}
	mk := func(name string, key ed25519.PrivateKey) string {
		d := filepath.Join(root, name)
		os.MkdirAll(d, 0o700)
		if err := storeOnUSB(d, key, []byte("one-pass-123"), fast); err != nil {
			t.Fatal(err)
		}
		return d
	}
	daily, safe, stranger := mk("P3SIG-DAILY", k), mk("P3SIG-SAFE", k), mk("OTHER", other)
	if !sameKey([]string{daily, safe}) {
		t.Fatal("DAILY and SAFE hold the same key")
	}
	if sameKey([]string{daily, stranger}) {
		t.Fatal("a stick with another key is not the same")
	}
}

// The run's passphrase opens every file locked with it, without asking again.
func TestUnlockOnStickReusesThePassphrase(t *testing.T) {
	t.Setenv("P3SIG_PASSPHRASE", "one-pass-123")
	resetRun(t)
	n := 0
	for i := 0; i < 3; i++ {
		if _, err := unlockOnStick("file", func(p []byte) error {
			n++
			if string(p) != "one-pass-123" {
				t.Fatalf("got %q", p)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if n != 3 {
		t.Fatalf("opened %d times", n)
	}
}

func TestStickNames(t *testing.T) {
	if got := cleanStickName(" office safe!\n"); got != "OFFICE-SAFE" {
		t.Fatalf("got %q", got)
	}
	d := filepath.Join(t.TempDir(), "NO NAME")
	os.MkdirAll(d, 0o700)
	if stickLabel(d) != "" {
		t.Fatal("an unnamed stick has no label")
	}
	if err := nameStick(d, "safe"); err != nil {
		t.Fatal(err)
	}
	if stickLabel(d) != "SAFE" || driveName(d) != "SAFE" {
		t.Fatalf("label %q name %q", stickLabel(d), driveName(d))
	}
	if st, err := usbState(d); err != nil || st != "blank" {
		t.Fatalf("a named stick with no key is still blank: %q %v", st, err)
	}
}

func TestUSBWipeRemovesOnlyP3sigFiles(t *testing.T) {
	resetRun(t)
	d := filepath.Join(t.TempDir(), "P3SIG-DAILY")
	os.MkdirAll(d, 0o700)
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	if err := storeOnUSB(d, k, []byte("one-pass-123"), Argon2Params{MemKiB: 64, Time: 1, Par: 1}); err != nil {
		t.Fatal(err)
	}
	nameStick(d, "DAILY")
	os.WriteFile(filepath.Join(d, "holiday.jpg"), []byte("mine"), 0o600)
	os.WriteFile(filepath.Join(d, vcContainerFile), []byte("old"), 0o600)
	stop := bufio.NewReader(strings.NewReader("no\n"))
	if err := usbWipe(map[string]string{"drive": d, "force": "true"}, stop); err != nil || !fileExists(usbKeyPath(d)) {
		t.Fatalf("anything but WIPE must change nothing: %v", err)
	}
	if err := usbWipe(map[string]string{"drive": d, "force": "true"}, bufio.NewReader(strings.NewReader("WIPE\n"))); err != nil {
		t.Fatal(err)
	}
	if len(p3sigStickFiles(d)) != 0 || fileExists(filepath.Join(d, usbDir)) {
		t.Fatalf("left: %v", p3sigStickFiles(d))
	}
	if !fileExists(filepath.Join(d, "holiday.jpg")) {
		t.Fatal("other files must stay")
	}
}

func TestDescribeResetInPlainWords(t *testing.T) {
	got := describeReset(map[string]int{"p3sig_secrets": 3, "p3sig_policy_roots": 1, "p3sig_keys": 0})
	if !strings.Contains(got, "3  secrets") || !strings.Contains(got, "1  policy root") || strings.Contains(got, "keys") {
		t.Fatalf("%q", got)
	}
}
