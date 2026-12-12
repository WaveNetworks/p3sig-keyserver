package main

// usbvault.go — the vault/root key on a plain FAT USB stick (task #2630).
//
// Replaces VeraCrypt + scripts/make-vault-usbs.sh: the key is stored as ONE
// passphrase-wrapped file (wrap.go scheme 0x02, Argon2id + AES-GCM), so there is
// no sudo, no mounting and no container — the same on Linux, macOS and Windows.
//
//	<drive>/P3SIG/vault.p3w       wrapped 64-byte Ed25519 private key
//	<drive>/P3SIG/PUBLIC-KEY.txt  the public key + fingerprint, in the clear
//
// Rules carried over from make-vault-usbs.sh: never overwrite an existing key;
// a drive that already holds a p3sig key is resumed (unwrapped and checked), any
// other non-empty drive is refused; every copy is read back and must unwrap to
// the same key before it counts.

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	usbDir     = "P3SIG"
	usbKeyFile = "vault.p3w"
	usbPubFile = "PUBLIC-KEY.txt"
)

func usbKeyPath(drive string) string { return filepath.Join(drive, usbDir, usbKeyFile) }

// ignorable: what an OS drops on a fresh FAT stick; it does not make it "used".
var usbIgnorable = map[string]bool{
	"System Volume Information": true, ".Trashes": true, ".Spotlight-V100": true,
	".fseventsd": true, ".DS_Store": true, "._.Trashes": true, "lost+found": true, ".metadata_never_index": true,
}

// usbState: "p3sig" (holds a key — resume), "blank", or an error for a used drive.
func usbState(drive string) (string, error) { return usbStateAllow(drive, nil) }

// usbStateAllow is usbState that also treats the files in allow as leftovers:
// `usb migrate` writes the new key next to an old VeraCrypt container.
func usbStateAllow(drive string, allow map[string]bool) (string, error) {
	if _, err := os.Stat(usbKeyPath(drive)); err == nil {
		return "p3sig", nil
	}
	ents, err := os.ReadDir(drive)
	if err != nil {
		return "", err
	}
	for _, e := range ents {
		if usbIgnorable[e.Name()] || allow[e.Name()] {
			continue
		}
		if e.Name() == usbDir { // interrupted before the key landed: only leftovers inside
			continue
		}
		return "", fmt.Errorf("%s is not empty (has %q) — use a blank stick; p3sig never writes over other files", drive, e.Name())
	}
	return "blank", nil
}

// writeUSBKey writes the wrapped key so that an existing key is never replaced:
// temp file, fsync, then a hard link to the final name (fails if it exists).
func writeUSBKey(drive string, blob []byte, pub ssh.PublicKey) error {
	dir := filepath.Join(drive, usbDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	final := usbKeyPath(drive)
	if _, err := os.Stat(final); err == nil {
		return fmt.Errorf("%s already holds a key — not overwriting it", final)
	}
	tmp := final + ".partial"
	_ = os.Remove(tmp) // leftover from an interrupted run; never a finished key
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(blob); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Link(tmp, final)
		if err != nil && !errors.Is(err, os.ErrExist) { // FAT on some OSes has no hard links
			if _, serr := os.Stat(final); serr == nil {
				err = os.ErrExist
			} else {
				err = os.Rename(tmp, final)
			}
		}
	}
	_ = os.Remove(tmp)
	if err != nil {
		return fmt.Errorf("writing %s: %w", final, err)
	}
	fp := ssh.FingerprintSHA256(pub)
	_ = os.WriteFile(filepath.Join(dir, usbPubFile), []byte(authorizedKey(pub)+" p3sig-vault\n"+fp+"\n"), 0o644)
	return nil
}

// readUSBKey unwraps the key on drive with passphrase.
func readUSBKey(drive string, passphrase []byte) (ed25519.PrivateKey, error) {
	blob, err := os.ReadFile(usbKeyPath(drive))
	if err != nil {
		return nil, err
	}
	raw, err := UnwrapPassphrase(blob, passphrase)
	if err != nil {
		return nil, errors.New("wrong passphrase (or the key file is damaged)")
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, ErrBadFormat
	}
	return ed25519.PrivateKey(raw), nil
}

// storeOnUSB puts key on drive under passphrase and proves the copy: the file
// read back from the stick must unwrap to the same key. A drive that already
// holds a key is resumed instead: it must unwrap (with passphrase) to key.
func storeOnUSB(drive string, key ed25519.PrivateKey, passphrase []byte, p Argon2Params) error {
	return storeOnUSBAllow(drive, key, passphrase, p, nil)
}

func storeOnUSBAllow(drive string, key ed25519.PrivateKey, passphrase []byte, p Argon2Params, allow map[string]bool) error {
	st, err := usbStateAllow(drive, allow)
	if err != nil {
		return err
	}
	if st == "blank" {
		blob, err := WrapPassphrase(key, passphrase, p)
		if err != nil {
			return err
		}
		pub, _ := ssh.NewPublicKey(key.Public())
		if err := writeUSBKey(drive, blob, pub); err != nil {
			return err
		}
	}
	got, err := readUSBKey(drive, passphrase)
	if err != nil {
		return fmt.Errorf("%s: %w", drive, err)
	}
	if !bytes.Equal(got, key) {
		return fmt.Errorf("%s holds a DIFFERENT key — not touching it; use another stick", drive)
	}
	return nil
}

// pickUSB: --drive, else the removable drives (optionally only p3sig ones),
// confirmed by the user when it was guessed.
func pickUSB(f map[string]string, in *bufio.Reader, wantKey bool, label string) (string, error) {
	if d := f["drive"]; d != "" && d != "true" {
		return d, nil
	}
	var cands []string
	for _, m := range removableMounts() {
		_, err := os.Stat(usbKeyPath(m))
		if (err == nil) == wantKey || !wantKey {
			cands = append(cands, m)
		}
	}
	if len(cands) == 0 {
		return "", fmt.Errorf("no %s found — plug it in (or name it: --drive PATH)", label)
	}
	// Reading a key: one stick, or sticks that hold the same key, need no question.
	if wantKey && (len(cands) == 1 || sameKey(cands)) {
		if len(cands) > 1 {
			fmt.Printf("Using %s (%s holds the same key).\n", driveName(cands[0]), driveName(cands[1]))
		} else {
			fmt.Printf("Using %s.\n", driveName(cands[0]))
		}
		return cands[0], nil
	}
	for i, c := range cands {
		fmt.Printf("  [%d] %s\n", i+1, c)
	}
	pick := cands[0]
	if len(cands) > 1 {
		fmt.Printf("Which one is the %s? number: ", label)
		line, _ := in.ReadString('\n')
		var n int
		if _, err := fmt.Sscanf(strings.TrimSpace(line), "%d", &n); err != nil || n < 1 || n > len(cands) {
			return "", errors.New("no drive picked")
		}
		pick = cands[n-1]
	}
	if !confirm(in, fmt.Sprintf("Use %s as the %s?", pick, label)) {
		return "", errors.New("stopped")
	}
	return pick, nil
}

func newUSBPassphrase(label string) ([]byte, error) {
	if p, ok := os.LookupEnv("P3SIG_PASSPHRASE"); ok {
		return []byte(p), nil
	}
	a, _ := readPassphrase(label + " passphrase: ")
	if len(a) < 8 {
		return nil, errors.New("use a passphrase of at least 8 characters")
	}
	b, _ := readPassphrase("Again: ")
	if a != b {
		return nil, errors.New("passphrases did not match")
	}
	return []byte(a), nil
}

// loadKeyFile reads a p3sig vault key (base64 Ed25519) or an OpenSSH ed25519 key.
func loadKeyFile(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data))); err == nil && len(raw) == ed25519.PrivateKeySize {
		return ed25519.PrivateKey(raw), nil
	}
	k, err := ssh.ParseRawPrivateKey(data)
	if err != nil {
		return nil, err
	}
	if pk, ok := k.(*ed25519.PrivateKey); ok {
		return *pk, nil
	}
	return nil, fmt.Errorf("%s is not an Ed25519 key", path)
}

// cmdUSB: p3sig usb init [--from KEYFILE] [--drive PATH] | clone [--drive PATH --to PATH]
func cmdUSB(sub string, f map[string]string) error {
	in := bufio.NewReader(os.Stdin)
	switch sub {
	case "init":
		fmt.Print("This makes your vault key and puts the same key on two USB sticks: DAILY (stays with you) and SAFE (goes in a safe).\n" + onePassphraseNote + namesNote + "\n")
		if f["drive"] == "" {
			if blanks := blankSticks(); len(blanks) == 2 {
				return usbInitBoth(f, in, blanks)
			}
		}
		drive, err := pickUSB(f, in, false, "DAILY stick")
		if err != nil {
			return err
		}
		st, err := usbState(drive)
		if err != nil {
			return err
		}
		var key ed25519.PrivateKey
		var pass []byte
		switch {
		case st == "p3sig":
			fmt.Printf("%s already holds a p3sig key — resuming with it (nothing is overwritten).\n", drive)
			if key, pass, err = readStickKey(drive); err != nil {
				return err
			}
		case f["from"] != "" && f["from"] != "true":
			if key, err = loadKeyFile(f["from"]); err != nil {
				return fmt.Errorf("--from: %w", err)
			}
		default:
			if _, key, err = ed25519.GenerateKey(rand.Reader); err != nil {
				return err
			}
		}
		if pass == nil {
			if pass, err = newUSBPassphrase("New passphrase for your USB sticks"); err != nil {
				return err
			}
		}
		if err := storeOnUSB(drive, key, pass, DefaultArgon2); err != nil {
			return err
		}
		name := askStickName(in, "DAILY")
		if err := nameStick(drive, name); err != nil {
			return err
		}
		pub, _ := ssh.NewPublicKey(key.Public())
		fmt.Printf("%s ready: %s\n", name, ssh.FingerprintSHA256(pub))
		fmt.Println("\nStep 1 of 2 done. Now plug the SAFE stick (DAILY can stay plugged in) and press Enter.\nSafe to stop here: `p3sig usb clone` makes SAFE later, with the same passphrase.")
		if _, err := in.ReadString('\n'); err != nil {
			return nil
		}
		if err := cloneTo(f, in, key, pass, "SAFE"); err != nil {
			return err
		}
		return usbRegister(f, key)
	case "register": // resume the account step later: p3sig usb register [--drive PATH] [--register-with KEY]
		key, err := usbKey("usb:" + f["drive"])
		if err != nil {
			return err
		}
		return usbRegister(f, key)
	case "migrate":
		return cmdUSBMigrate(f, in)
	case "add":
		return usbAdd(f, in)
	case "wipe":
		return usbWipe(f, in)
	case "name": // p3sig usb name NEWNAME [--drive PATH]
		name := cleanStickName(f["name"])
		if name == "" {
			return errors.New("usage: p3sig usb name --name SAFE [--drive PATH]")
		}
		drive, err := pickUSB(f, in, true, "stick to name")
		if err != nil {
			return err
		}
		if err := nameStick(drive, name); err != nil {
			return err
		}
		fmt.Printf("%s is now named %s.\n", drive, name)
		return nil
	case "clone":
		src, err := pickUSB(map[string]string{"drive": f["drive"]}, in, true, "stick to copy FROM")
		if err != nil {
			return err
		}
		key, pass, err := readStickKey(src)
		if err != nil {
			return err
		}
		if f["to"] == "" && !hasBlankStick() {
			fmt.Println("Plug the stick to copy TO (you can leave this one plugged in) and press Enter.")
			in.ReadString('\n')
		}
		return cloneTo(map[string]string{"drive": f["to"]}, in, key, pass, firstNonEmpty(cleanStickName(f["name"]), "SPARE"))
	}
	return errors.New("usage: p3sig usb init [--from KEYFILE] [--drive PATH] [--register-with KEY] | p3sig usb add [--name SPARE] [--separate] | p3sig usb wipe [--drive A,B] | p3sig usb name --name NAME [--drive PATH] | p3sig usb migrate [--drive PATH] [--key-file PATH] | p3sig usb migrate --finish | p3sig usb clone [--drive FROM] [--to PATH] | p3sig usb register [--drive PATH] [--register-with KEY]")
}

// cloneTo copies key onto another stick under the SAME passphrase (one passphrase
// for the sticks, owner 12-12).
func cloneTo(f map[string]string, in *bufio.Reader, key ed25519.PrivateKey, pass []byte, defName string) error {
	if d := f["drive"]; d == "" || d == "true" {
		var blanks []string
		for _, m := range removableMounts() {
			if st, err := usbState(m); err == nil && st == "blank" {
				blanks = append(blanks, m)
			}
		}
		if len(blanks) == 1 { // the only blank stick: no question, and never a stick that holds a key
			fmt.Printf("Using the blank stick %s.\n", blanks[0])
			f = map[string]string{"drive": blanks[0]}
		}
	}
	drive, err := pickUSB(f, in, false, "blank stick for "+defName)
	if err != nil {
		return err
	}
	if err := storeOnUSB(drive, key, pass, DefaultArgon2); err != nil {
		return err
	}
	name := askStickName(in, defName)
	if err := nameStick(drive, name); err != nil {
		return err
	}
	pub, _ := ssh.NewPublicKey(key.Public())
	fp := ssh.FingerprintSHA256(pub)
	fmt.Printf("%s ready and checked: %s, same key and same passphrase as your other sticks.\n\n", name, fp)
	return nil
}

// usbRegister puts the stick's key on the account and publishes the policy root
// for an account that has none. A key already on an account is left as is; a new
// one is added signed by an existing vault key (--register-with, else the saved
// login identity), then every secret is copied to it and checked. With no key to
// sign with (a brand-new account) it prints the public key to paste at signup.
func usbRegister(f map[string]string, key ed25519.PrivateKey) error {
	apiBase := firstNonEmpty(f["url"], os.Getenv("P3SIG_URL"), defaultAPI)
	call := func(action string, extra url.Values, v any) error {
		return userRequestKey(apiBase, action, key, extra, v)
	}
	if err := call("whoami", nil, nil); err != nil {
		existing := f["register-with"]
		if existing == "" || existing == "true" {
			if _, kp, ierr := resolveIdentity(map[string]string{"url": f["url"]}); ierr == nil {
				existing = kp
			}
		}
		if existing == "" {
			pub := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
			fmt.Printf("This key is not on a p3sig account yet. Paste its public key at sign-up (or Vault › Keys):\n\n  %s\n\n"+
				"then run `p3sig usb register` to finish. Already have a key? "+
				"`p3sig usb register --register-with <that key or usb:PATH>`.\n", pub)
			return nil
		}
		old, err := loadKey(existing)
		if err != nil {
			return fmt.Errorf("--register-with: %w", err)
		}
		if old.Equal(key) || userRequestKey(apiBase, "whoami", old, nil, nil) != nil {
			// The saved login key IS this new key (an account emptied by start-over, or a
			// first setup): nothing on the account can vouch for it, so it is added on the site.
			pub := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
			fmt.Printf("Last step, on p3sig.com: sign in, open Vault keys, under \"I have a key\" paste:\n\n  %s\n\n"+
				"Then this computer can use it: p3sig login --key usb\n", pub)
			return nil
		}
		added, err := addVaultKey(func(action string, extra url.Values, v any) error {
			return userRequestKey(apiBase, action, old, extra, v)
		}, old, key, firstNonEmpty(f["label"], "Vault USB"), time.Now())
		if err != nil {
			return err
		}
		fmt.Printf("Registered on your account; %d secret cop(ies) made for it, and it opens everything.\n", added)
	} else {
		fmt.Println("This key is already registered on your account.")
	}
	var st policyStatus
	if err := call("getPolicyStatus", nil, &st); err != nil {
		return err
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return err
	}
	fp := ssh.FingerprintSHA256(signer.PublicKey())
	switch {
	case st.RootFP == "":
		// The root is its own key, made in its own step (owner 12-04 root split;
		// 12-12 one idea per sitting): never publish the vault key as the root.
		fmt.Println("Later, in its own step: your policy root, the key that approves your devices and machines.\n" +
			"When you get there: p3sig root init (it uses the same passphrase).")
	case st.RootFP == fp:
		fmt.Printf("Policy root already published: %s\n", fp)
	default:
		fmt.Printf("Your account's policy root is %s (another key); left as is.\n", st.RootFP)
	}
	return nil
}

// addVaultKey registers newKey signed by old (addMyVaultKey), then copies every
// secret old can open to newKey (getResealWork → saveResealed) and checks that no
// work is left for newKey. Returns how many copies it made.
func addVaultKey(call policyCall, old, newKey ed25519.PrivateKey, label string, now time.Time) (int, error) {
	newPub := base64.StdEncoding.EncodeToString(newKey.Public().(ed25519.PublicKey))
	ts := strconv.FormatInt(now.Unix(), 10)
	var r struct {
		KeyID string `json:"key_id"`
	}
	form := url.Values{"new_public_key": {newPub}, "label": {label}, "add_ts": {ts}}
	if err := setAddKeySigs(form, old, newPub, ts); err != nil {
		return 0, err
	}
	if err := call("addMyVaultKey", form, &r); err != nil {
		return 0, err
	}
	work := func() ([]resealWork, error) {
		var res struct {
			Work []resealWork `json:"work"`
		}
		err := call("getResealWork", nil, &res)
		return res.Work, err
	}
	ws, err := work()
	if err != nil {
		return 0, err
	}
	var out []resealCopy
	for _, w := range ws {
		var value string
		var meta secretMeta
		opened := false
		for _, c := range w.Copies {
			if m, err := openSecretName(c.Meta, old); err == nil {
				if v, err := openSealedBox(c.Enc, old); err == nil {
					value, meta, opened = v, m, true
					break
				}
			}
		}
		for _, m := range w.Missing {
			if m.KeyID != r.KeyID {
				continue
			}
			if !opened {
				return 0, fmt.Errorf("secret %s: none of its copies opens with the signing key", w.SecretID)
			}
			c, err := sealSecretFor(value, meta, m.KeyID, m.PublicKey, m.Kem)
			if err != nil {
				return 0, err
			}
			out = append(out, resealCopy{SecretID: w.SecretID, sealedCopy: c})
		}
	}
	if len(out) > 0 {
		payload, _ := json.Marshal(out)
		if err := call("saveResealed", url.Values{"sealed_copies": {string(payload)}}, nil); err != nil {
			return 0, err
		}
	}
	if ws, err = work(); err != nil {
		return 0, err
	}
	for _, w := range ws {
		for _, m := range w.Missing {
			if m.KeyID == r.KeyID {
				return len(out), fmt.Errorf("check failed: secret %s still has no copy for the new key — run `p3sig usb register` again", w.SecretID)
			}
		}
	}
	return len(out), nil
}

// usbKeyCache holds keys already unwrapped from a stick in this process, so a
// command that signs several requests (secret reseal, vault setup) asks for the
// passphrase once.
var usbKeyCache = map[string]ed25519.PrivateKey{}

// usbKey is the `usb` / `usb:PATH` key source: finds the stick holding a p3sig
// key and asks for its passphrase.
func usbKey(spec string) (ed25519.PrivateKey, error) {
	if k, ok := usbKeyCache[spec]; ok {
		return k, nil
	}
	f := map[string]string{"drive": strings.TrimPrefix(strings.TrimPrefix(spec, "usb"), ":")}
	drive, err := pickUSB(f, bufio.NewReader(os.Stdin), true, "vault stick")
	if err != nil {
		return nil, err
	}
	key, _, err := readStickKey(drive)
	if err != nil {
		return nil, err
	}
	usbKeyCache[spec] = key
	return key, nil
}

func isUSBSpec(spec string) bool { return spec == "usb" || strings.HasPrefix(spec, "usb:") }

func usbSigner(spec string) (ssh.Signer, error) {
	key, err := usbKey(spec)
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(key)
}

// setAddKeySigs signs "p3sig-add-key|<new key>|<ts>" with the old key twice: add_sig (Ed25519,
// what a pq=0 key is checked on) and add_sig_pq (the §4.4 hybrid, which p3sig.com requires once
// the old key is post-quantum, pq=1, and refuses Ed25519 alone).
func setAddKeySigs(form url.Values, old ed25519.PrivateKey, newPub, ts string) error {
	f := url.Values{}
	if err := setRequestSigs(f, old, []byte("p3sig-add-key|"+newPub+"|"+ts)); err != nil {
		return err
	}
	form.Set("add_sig", f.Get("signature"))
	form.Set("add_sig_pq", f.Get("signature_pq"))
	return nil
}

// blankSticks: plugged removable drives that are blank or already hold a p3sig key.
func blankSticks() []string {
	var out []string
	for _, m := range removableMounts() {
		if st, err := usbState(m); err == nil && (st == "blank" || st == "p3sig") {
			out = append(out, m)
		}
	}
	return out
}

func hasBlankStick() bool {
	for _, m := range removableMounts() {
		if st, err := usbState(m); err == nil && st == "blank" {
			return true
		}
	}
	return false
}

// usbInitBoth: two sticks plugged = one run, one passphrase, both written and checked.
func usbInitBoth(f map[string]string, in *bufio.Reader, sticks []string) error {
	daily, safe := sticks[0], sticks[1]
	if stickLabel(safe) == "DAILY" || stickLabel(daily) == "SAFE" {
		daily, safe = safe, daily
	}
	if !confirm(in, fmt.Sprintf("Use %s as DAILY (stays with you) and %s as SAFE (goes in your safe)?", daily, safe)) {
		return errors.New("stopped; nothing was written")
	}
	var key ed25519.PrivateKey
	var pass []byte
	var err error
	for _, d := range []string{daily, safe} { // resume: a stick that already holds a key keeps it
		if st, _ := usbState(d); st == "p3sig" {
			fmt.Printf("%s already holds a p3sig key — using it (nothing is overwritten).\n", d)
			if key, pass, err = readStickKey(d); err != nil {
				return err
			}
			break
		}
	}
	if key == nil {
		if f["from"] != "" && f["from"] != "true" {
			if key, err = loadKeyFile(f["from"]); err != nil {
				return fmt.Errorf("--from: %w", err)
			}
		} else if _, key, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return err
		}
	}
	if pass == nil {
		if pass, err = newUSBPassphrase("New passphrase for your USB sticks"); err != nil {
			return err
		}
	}
	for i, d := range []string{daily, safe} {
		if err := storeOnUSB(d, key, pass, DefaultArgon2); err != nil {
			return err
		}
		name := []string{"DAILY", "SAFE"}[i]
		if err := nameStick(d, name); err != nil {
			return err
		}
		fmt.Printf("Step %d of 2: %s holds your vault key, opens with your passphrase (read back and checked) and is named %s.\n", i+1, d, name)
	}
	pub, _ := ssh.NewPublicKey(key.Public())
	fmt.Printf("Both sticks ready: %s.\n"+
		"The two sticks look alike: unplug one and run `p3sig doctor` to see which is which, then mark them (tape or a marker).\n"+
		"Put SAFE away with the written passphrase.\n\n", ssh.FingerprintSHA256(pub))
	return usbRegister(f, key)
}

// usbAdd: a third (or later) stick. Default: a copy of your key, for your own
// spare. Option: its own key, registered on your account, for a stick kept
// somewhere you may need to cut off on its own.
func usbAdd(f map[string]string, in *bufio.Reader) error {
	src, err := pickUSB(map[string]string{"drive": f["from"]}, in, true, "one of your sticks")
	if err != nil {
		return err
	}
	key, pass, err := readStickKey(src)
	if err != nil {
		return err
	}
	if !hasBlankStick() && f["drive"] == "" {
		fmt.Println("Plug the new blank stick in (yours can stay plugged in) and press Enter.")
		in.ReadString('\n')
	}
	separate := f["separate"] == "true"
	if f["separate"] == "" {
		fmt.Print("What is this stick for?\n" +
			"  [1] Your own spare: a copy of your key (default)\n" +
			"  [2] Kept somewhere you may need to cut off on its own (an office safe, a family member):\n" +
			"      its own key, registered on your account; it opens all your secrets and can be removed alone\n" +
			"Choice [1]: ")
		line, _ := in.ReadString('\n')
		separate = strings.TrimSpace(line) == "2"
	}
	defName := firstNonEmpty(cleanStickName(f["name"]), "SPARE")
	if !separate {
		return cloneTo(map[string]string{"drive": f["drive"]}, in, key, pass, defName)
	}
	drive, err := pickUSB(map[string]string{"drive": f["drive"]}, in, false, "blank stick for "+defName)
	if err != nil {
		return err
	}
	_, newKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := storeOnUSB(drive, newKey, pass, DefaultArgon2); err != nil {
		return err
	}
	name := askStickName(in, defName)
	if err := nameStick(drive, name); err != nil {
		return err
	}
	apiBase := firstNonEmpty(f["url"], os.Getenv("P3SIG_URL"), defaultAPI)
	added, err := addVaultKey(func(action string, extra url.Values, v any) error {
		return userRequestKey(apiBase, action, key, extra, v)
	}, key, newKey, "USB "+name, time.Now())
	if err != nil {
		return fmt.Errorf("%s holds its new key but it is not on your account yet (%w). Run `p3sig usb register --drive %s --register-with usb:%s` to finish", name, err, drive, src)
	}
	pub, _ := ssh.NewPublicKey(newKey.Public())
	fmt.Printf("%s ready: its own key %s, same passphrase as your other sticks, registered on your account (%d secret cop(ies) made for it).\n"+
		"To cut it off later: remove \"USB %s\" on p3sig.com › Vault keys.\n", name, ssh.FingerprintSHA256(pub), added, name)
	return nil
}
