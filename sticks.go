package main

// One passphrase for the sticks, and one run for both of them (owner 2026-12-12:
// "yes make the rule one passphrase"; "I shouldn't have to do things twice if I
// have both usb's plugged in").
//
// The passphrase is asked once per run and reused for everything on the sticks:
// the vault key (P3SIG/vault.p3w) and the policy root (P3SIG/root.p3w), on both
// sticks. A file locked with a different passphrase (sticks made before the
// rule) asks again, naming the stick and the file, and nothing changes on a
// wrong try. Reads never ask "which stick?" when the plugged sticks hold the
// same key.

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
)

// stickPass is this run's passphrase for the sticks, once one has opened something.
var stickPass []byte

const (
	stickPassPrompt = "Passphrase for your USB sticks: "
	// onePassphraseNote is said before any setup that creates the passphrase.
	onePassphraseNote = "This creates 1 passphrase. Write it down: it unlocks your USB sticks.\n" +
		"Keep the written copy with the SAFE stick, not on this computer.\n"
)

// unlockOnStick opens one file on a stick (what names it for the person, e.g.
// "your vault key on DAILY") with the run's stick passphrase, asking for it the
// first time, and asking again by name when this file was locked with another
// one. Returns the passphrase that opened it.
func unlockOnStick(what string, open func(pass []byte) error) ([]byte, error) {
	if stickPass == nil {
		if p, ok := os.LookupEnv("P3SIG_PASSPHRASE"); ok {
			stickPass = []byte(p)
		}
	}
	prompt := stickPassPrompt
	if stickPass != nil {
		if err := open(stickPass); err == nil {
			return stickPass, nil
		}
		fmt.Printf("Your sticks' passphrase does not open %s: it was locked with a different one.\n", what)
		prompt = "Passphrase for " + what + ": "
	}
	for try := 0; try < 3; try++ {
		p, err := readPassphrase(prompt)
		if err != nil {
			return nil, err
		}
		if err := open([]byte(p)); err == nil {
			if stickPass == nil {
				stickPass = []byte(p)
			}
			return []byte(p), nil
		}
		fmt.Printf("That passphrase did not open %s. Nothing changed; try again.\n", what)
	}
	return nil, fmt.Errorf("could not open %s: wrong passphrase (or the file is damaged). Nothing changed", what)
}

// driveName is how a stick is named to the person: DAILY / SAFE, else its path.
func driveName(drive string) string {
	if l := stickLabel(drive); l != "" {
		return l
	}
	return filepath.Base(filepath.Clean(drive))
}

// keySticks: the plugged sticks holding a p3sig vault key.
func keySticks() []string {
	var out []string
	for _, m := range removableMounts() {
		if _, err := os.Stat(usbKeyPath(m)); err == nil {
			out = append(out, m)
		}
	}
	return out
}

// stickFP: the fingerprint in a stick's P3SIG/PUBLIC-KEY.txt ("" if unreadable).
func stickFP(drive string) string {
	b, err := os.ReadFile(filepath.Join(drive, usbDir, usbPubFile))
	if err != nil {
		return ""
	}
	_, fp := pubFromText(b)
	return fp
}

// sameKey: every stick names the same, readable public key.
func sameKey(drives []string) bool {
	if len(drives) == 0 {
		return false
	}
	first := stickFP(drives[0])
	if first == "" {
		return false
	}
	for _, d := range drives[1:] {
		if stickFP(d) != first {
			return false
		}
	}
	return true
}

// readStickKey opens the vault key on drive with the run's passphrase.
func readStickKey(drive string) (ed25519.PrivateKey, []byte, error) {
	var key ed25519.PrivateKey
	pass, err := unlockOnStick("your vault key on "+driveName(drive), func(p []byte) error {
		k, err := readUSBKey(drive, p)
		key = k
		return err
	})
	return key, pass, err
}
