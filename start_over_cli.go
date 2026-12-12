package main

// p3sig start-over — start over (owner 2026-12-12: "no we should start over
// from scratch"). Erases everything on the p3sig account that a vault key or the
// policy root stands behind, and keeps the login. Signed with a vault key from the
// sticks: the server refuses a session or a device for this, so a stolen login can
// never drop the root. Shows exactly what would go (a dry run) before asking.
//
// p3sig usb wipe — empty the sticks of p3sig's own files for a fresh `usb init`.
// Refuses while the stick's key is still on an account (that would leave the
// account's secrets unreadable forever): reset the account first.

import (
	"bufio"
	"crypto/rand"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

var resetWords = map[string]string{
	"p3sig_keys": "vault, machine and org keys", "p3sig_secrets": "secrets", "p3sig_machines": "machines",
	"p3sig_bundles": "bundles", "p3sig_ssh_keys": "SSH keys", "p3sig_ssh_cas": "SSH certificate authorities",
	"p3sig_ssh_revocations": "SSH revocations", "p3sig_orgs": "organizations only you are in",
	"p3sig_policy_roots": "policy root", "p3sig_root_handovers": "root handovers",
	"p3sig_policy_blobs": "signed policies and device approvals", "p3sig_policy_agent_status": "machine check-ins",
	"p3sig_policy_settings": "policy settings", "p3sig_recipient_rosters": "recipient lists",
	"p3sig_policy_alerts": "policy alerts", "p3sig_device_keys": "enrolled devices", "p3sig_apps": "hosted apps",
	"p3sig_keyservers": "key servers", "p3sig_enroll_tokens": "enrollment tokens",
	"p3sig_revoked_copies": "copies kept for undo", "p3sig_bundle_grants": "bundle grants", "p3sig_org_members": "org memberships",
}

func describeReset(erased map[string]int) string {
	var lines []string
	for t, n := range erased {
		if n <= 0 {
			continue
		}
		w := resetWords[t]
		if w == "" {
			w = strings.ReplaceAll(strings.TrimPrefix(t, "p3sig_"), "_", " ")
		}
		lines = append(lines, fmt.Sprintf("  %4d  %s", n, w))
	}
	sort.Strings(lines)
	if len(lines) == 0 {
		return "  nothing: the account's vault is already empty\n"
	}
	return strings.Join(lines, "\n") + "\n"
}

func cmdStartOver(f map[string]string) error {
	apiBase := firstNonEmpty(f["url"], os.Getenv("P3SIG_URL"), defaultAPI)
	spec := f["key"]
	if spec == "" || spec == "true" {
		if _, kp, err := resolveIdentity(f); err == nil {
			spec = kp
		} else {
			spec = "usb"
		}
	}
	fmt.Print("Start over: this erases everything in your p3sig vault. Your login to p3sig.com (email, password) stays as it is.\n" +
		"It is signed with your vault key, so first it opens the key on your sticks.\n\n")
	key, err := loadKey(spec)
	if err != nil {
		return err
	}
	call := func(extra url.Values, v any) error { return userRequestKey(apiBase, "accountReset", key, extra, v) }
	var plan struct {
		Erased map[string]int `json:"erased"`
	}
	if err := call(url.Values{"dry_run": {"1"}}, &plan); err != nil {
		return err
	}
	fmt.Print("This would erase, for good:\n" + describeReset(plan.Erased) +
		"Secrets cannot be recovered afterwards: nobody, including p3sig, has another copy.\n" +
		"Nothing has changed yet.\n\nType START OVER to erase it (anything else stops): ")
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if strings.TrimSpace(line) != "START OVER" {
		fmt.Println("Stopped. Nothing was erased.")
		return nil
	}
	var done struct {
		Erased map[string]int `json:"erased"`
	}
	if err := call(url.Values{"confirm": {"START OVER"}}, &done); err != nil {
		return err
	}
	fmt.Print("Done. Erased:\n" + describeReset(done.Erased) +
		"Your login to p3sig.com still works; the vault is empty. Next, a fresh start on your sticks:\n" +
		"  p3sig usb wipe     empties both sticks (plug both in)\n" +
		"  p3sig usb init     makes your new vault key on both, with one passphrase\n")
	return nil
}

// p3sigStickFiles: everything p3sig writes on a stick, and nothing else.
func p3sigStickFiles(drive string) []string {
	var out []string
	for _, n := range []string{usbKeyFile, rootKeyFile, usbPubFile, rootPubFile, stickNameFile} {
		p := filepath.Join(drive, usbDir, n)
		if _, err := os.Stat(p); err == nil {
			out = append(out, p)
		}
	}
	if _, err := os.Stat(legacyContainer(drive)); err == nil { // the old VeraCrypt format (10-27)
		out = append(out, legacyContainer(drive))
		if p := filepath.Join(drive, usbPubFile); fileExists(p) {
			out = append(out, p)
		}
	}
	return out
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func usbWipe(f map[string]string, in *bufio.Reader) error {
	var drives []string
	if d := f["drive"]; d != "" && d != "true" {
		drives = strings.Split(d, ",")
	} else {
		for _, m := range removableMounts() {
			if len(p3sigStickFiles(m)) > 0 {
				drives = append(drives, m)
			}
		}
	}
	if len(drives) == 0 {
		return errors.New("no stick with p3sig files is plugged in")
	}
	// Never strand an account: a key still registered there is the only way into its secrets.
	if f["force"] != "true" {
		apiBase := firstNonEmpty(f["url"], os.Getenv("P3SIG_URL"), defaultAPI)
		for _, d := range drives {
			if !fileExists(usbKeyPath(d)) {
				continue
			}
			fmt.Printf("Checking whether the key on %s is still on a p3sig account (it opens with your sticks' passphrase).\n", driveName(d))
			key, _, err := readStickKey(d)
			if err != nil {
				fmt.Printf("Could not open %s, so its key can't be used anyway.\n", driveName(d))
				continue
			}
			if userRequestKey(apiBase, "whoami", key, nil, nil) == nil {
				return fmt.Errorf("the key on %s is still on your p3sig account. Wiping it would leave that account's secrets unreadable forever.\n"+
					"Start over first (p3sig start-over), or keep this stick", driveName(d))
			}
		}
	}
	fmt.Println("This removes p3sig's files from:")
	var names []string
	for _, d := range drives {
		names = append(names, driveName(d))
		fmt.Printf("  %s (%s):\n", driveName(d), d)
		for _, p := range p3sigStickFiles(d) {
			fmt.Printf("    %s\n", p)
		}
	}
	fmt.Print("Other files on the sticks are left alone. Nothing has changed yet.\nType WIPE to remove them (anything else stops): ")
	line, _ := in.ReadString('\n')
	if strings.TrimSpace(line) != "WIPE" {
		fmt.Println("Stopped. Nothing was removed.")
		return nil
	}
	for _, d := range drives {
		for _, p := range p3sigStickFiles(d) {
			if err := scrubFile(p); err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
		}
		_ = os.Remove(filepath.Join(d, usbDir)) // only if empty
	}
	fmt.Printf("Done: %s %s blank for p3sig. Next: p3sig usb init\n"+
		"(Deleting files on a USB stick does not reliably erase them from the chip. Before giving a stick away, reformat it.)\n",
		strings.Join(names, " and "), map[bool]string{true: "are", false: "is"}[len(names) > 1])
	return nil
}

// scrubFile overwrites a file with random bytes, then removes it (best effort on flash).
func scrubFile(p string) error {
	if st, err := os.Stat(p); err == nil && st.Size() > 0 && st.Size() <= 128<<20 {
		if fh, err := os.OpenFile(p, os.O_WRONLY, 0); err == nil {
			buf := make([]byte, 1<<20)
			for left := st.Size(); left > 0; left -= int64(len(buf)) {
				n := int64(len(buf))
				if left < n {
					n = left
				}
				rand.Read(buf[:n])
				fh.Write(buf[:n])
			}
			fh.Sync()
			fh.Close()
		}
	}
	return os.Remove(p)
}
