package main

// The policy root, split from the vault key (task #2928).
//
//	p3sig root init     a NEW root with its own seed (never derived from the vault
//	                    seed: losing one must not give the other), hybrid Ed25519 +
//	                    ML-DSA-65 (docs/post-quantum.md §4.4), written as its own
//	                    file P3SIG/root.p3w on every plugged vault stick, wrapped with
//	                    the sticks' own passphrase (one passphrase, owner 12-12).
//	p3sig root rotate   the signed handover: the OLD root and the NEW root both sign
//	                    "root vN+1 = <pk>" (root_chain.go), the server checks it
//	                    (policyRootHandover) and publishes the chain, and pinned
//	                    agents walk to the new root on their next pull. Then every
//	                    live delegation, the freshness delegations and the
//	                    revocation list are re-signed by the new root, because
//	                    blobs signed by the old root stop verifying after the move.
//	p3sig root status   which root the account is on (version, pin).
//
// The root signs only delegations, handovers and revocations; policies stay
// signed by delegated devices. A root key spec is `root` / `root:DRIVE` (the
// root file on a vault stick) or `root:FILE.p3w`, accepted wherever a
// --root-key is (policy delegate / revoke / freshness-delegate).
// Emergency (old root lost): no handover is possible, so each machine is
// re-pinned by hand with `p3sig agent pull --root <new pin>` (docs/signed-policy.md).

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	rootKeyFile = "root.p3w"
	rootPubFile = "ROOT-PUBLIC-KEY.txt"
)

func isRootSpec(spec string) bool { return spec == "root" || strings.HasPrefix(spec, "root:") }

// newRootKey: a fresh root seed from the OS RNG and its hybrid signer.
func newRootKey() (ed25519.PrivateKey, *HybridSigner, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, nil, err
	}
	h, err := NewHybridSigner(seed)
	if err != nil {
		return nil, nil, err
	}
	return ed25519.NewKeyFromSeed(seed), h, nil
}

// rootKeyOf turns a root seed into the rootKey the chain code signs with.
func rootKeyOf(priv ed25519.PrivateKey) (rootKey, error) {
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return rootKey{}, err
	}
	h, err := NewHybridSigner(priv.Seed())
	if err != nil {
		return rootKey{}, err
	}
	return rootKey{SSH: s, PQ: h}, nil
}

// writeRootFile wraps key under passphrase into path and proves the copy reads back.
func writeRootFile(path string, key ed25519.PrivateKey, passphrase []byte, p Argon2Params) error {
	if _, err := os.Stat(path); err == nil {
		got, err := readRootFile(path, passphrase)
		if err != nil {
			return fmt.Errorf("%s already holds a policy root that this passphrase does not open: %w", path, err)
		}
		if !got.Equal(key) {
			return fmt.Errorf("%s already holds a DIFFERENT policy root — refusing to overwrite it", path)
		}
		return nil
	}
	blob, err := WrapPassphrase(key, passphrase, p)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, blob, 0o600); err != nil {
		return err
	}
	h, _ := NewHybridSigner(key.Seed())
	pub, _ := ssh.NewPublicKey(key.Public())
	info := fmt.Sprintf("p3sig policy root (NOT the vault key)\n%s\npost-quantum pin: %s\n", authorizedKey(pub), rootPQFingerprint(h.PublicKey()))
	_ = os.WriteFile(filepath.Join(filepath.Dir(path), rootPubFile), []byte(info), 0o644)
	got, err := readRootFile(path, passphrase)
	if err != nil || !got.Equal(key) {
		return fmt.Errorf("check failed: %s did not read back as the new root", path)
	}
	return nil
}

func readRootFile(path string, passphrase []byte) (ed25519.PrivateKey, error) {
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := UnwrapPassphrase(blob, passphrase)
	if err != nil {
		return nil, errors.New("wrong passphrase (or the root file is damaged)")
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, errors.New("the root file does not hold an Ed25519 key")
	}
	return ed25519.PrivateKey(raw), nil
}

var rootKeyCache = map[string]ed25519.PrivateKey{}

// rootSpecKey reads the root behind `root` / `root:DRIVE` / `root:FILE.p3w`.
func rootSpecKey(spec string) (ed25519.PrivateKey, error) {
	if k, ok := rootKeyCache[spec]; ok {
		return k, nil
	}
	arg := strings.TrimPrefix(strings.TrimPrefix(spec, "root"), ":")
	path := arg
	if !strings.HasSuffix(arg, ".p3w") {
		drive, err := pickUSB(map[string]string{"drive": arg}, bufio.NewReader(os.Stdin), true, "vault stick holding the policy root")
		if err != nil {
			return nil, err
		}
		path = filepath.Join(drive, usbDir, rootKeyFile)
	}
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("no policy root at %s (run `p3sig root init`): %w", path, err)
	}
	what := "the policy root file " + path
	if !strings.HasSuffix(arg, ".p3w") {
		what = "your policy root on " + driveName(filepath.Dir(filepath.Dir(path)))
	}
	var k ed25519.PrivateKey
	if _, err := unlockOnStick(what, func(p []byte) error {
		var err error
		k, err = readRootFile(path, p)
		return err
	}); err != nil {
		return nil, err
	}
	rootKeyCache[spec] = k
	return k, nil
}

func cmdRoot(sub string, f map[string]string) error {
	switch sub {
	case "init":
		return cmdRootInit(f)
	case "status", "rotate":
	default:
		return errors.New("usage: p3sig root init [--out FILE.p3w] | status | rotate --old-root-key SPEC --new-root-key root[:DRIVE|FILE.p3w] [--expires 730d]")
	}
	apiBase, keyPath, err := resolveIdentity(f)
	if err != nil {
		return err
	}
	call := func(action string, extra url.Values, v any) error {
		return userRequest(apiBase, action, keyPath, extra, v)
	}
	if sub == "status" {
		var st policyStatus
		if err := call("getPolicyStatus", nil, &st); err != nil {
			return err
		}
		fmt.Print(describeRoot(st))
		return nil
	}
	fmt.Print("This hands your account from its current policy root to the new one on your sticks.\n" +
		"Both sign the handover, so it opens two keys on your sticks with your sticks' passphrase.\n" +
		"Your machines follow by themselves on their next check-in; nothing else changes.\n\n")
	old, err := loadRootKey(firstNonEmpty(f["old-root-key"], f["root-key"]))
	if err != nil {
		return fmt.Errorf("could not open the current root (--old-root-key): %w", err)
	}
	next, err := loadRootKey(firstNonEmpty(f["new-root-key"], "root"))
	if err != nil {
		return fmt.Errorf("could not open the new root (--new-root-key; made by `p3sig root init`): %w", err)
	}
	var exp int64
	if f["expires"] != "" {
		if exp, err = parseExpiry(f["expires"], time.Now()); err != nil {
			return err
		}
	}
	res, err := rootRotate(call, old, next, exp, time.Now())
	if err != nil {
		return err
	}
	fmt.Printf("Done: your account's policy root is now %s (was %s, version %d).\n", res.NewPin, res.PrevPin, res.Version)
	fmt.Printf("re-signed under the new root: %d delegation(s), %d freshness key(s), revocation list v%d\n", res.Delegations, res.Freshness, res.Revocations)
	fmt.Println("Pinned machines follow the signed handover on their next pull — nothing to re-pin.")
	return nil
}

// loadRootKey: a root that can sign a handover. Hybrid when the spec holds a
// seed (root file, vault stick, key file), classical otherwise (agent/dongle).
func loadRootKey(spec string) (rootKey, error) {
	s, err := loadSigner(spec)
	if err != nil {
		return rootKey{}, err
	}
	h, err := loadVaultHybrid(spec)
	if err != nil {
		return rootKey{}, err
	}
	return rootKey{SSH: s, PQ: h}, nil
}

// cmdRootInit makes the policy root and puts it on every plugged vault stick in
// one run, locked with the sticks' own passphrase (one passphrase, owner 12-12).
// A root already on a stick is copied to the others, never replaced, so running
// it again with the other stick plugged finishes the job.
func cmdRootInit(f map[string]string) error {
	if out := f["out"]; out != "" {
		key, h, err := newRootKey()
		if err != nil {
			return err
		}
		pass, err := newUSBPassphrase("Passphrase for the root file")
		if err != nil {
			return err
		}
		if err := writeRootFile(out, key, pass, DefaultArgon2); err != nil {
			return err
		}
		fmt.Printf("policy root written to %s\npost-quantum pin: %s\n", out, rootPQFingerprint(h.PublicKey()))
		return nil
	}
	var drives []string
	for _, l := range []string{"daily", "safe"} {
		if d := f[l]; d != "" && d != "true" {
			drives = append(drives, d)
		}
	}
	if len(drives) == 0 {
		drives = keySticks()
	}
	if len(drives) == 0 {
		return errors.New("no vault stick is plugged in. Plug in your sticks (made by `p3sig usb init`) and run this again")
	}
	if len(drives) > 1 && !sameKey(drives) {
		return errors.New("the plugged sticks hold different vault keys. Plug only your own two sticks (`p3sig doctor` shows what each holds)")
	}
	var key ed25519.PrivateKey
	for _, d := range drives { // resume: copy an existing root, never make a second one
		path := filepath.Join(d, usbDir, rootKeyFile)
		if _, err := os.Stat(path); err == nil {
			k, err := rootSpecKey("root:" + d)
			if err != nil {
				return err
			}
			key = k
			fmt.Printf("%s already holds your policy root; copying it to the other stick.\n", driveName(d))
			break
		}
	}
	if key == nil {
		fmt.Print("This makes your policy root: a separate key that approves your devices and signs your machines' rules.\n" +
			"It goes on your sticks as its own file, locked with the passphrase you already use for them. Nothing new to write down.\n\n")
		k, _, err := newRootKey()
		if err != nil {
			return err
		}
		key = k
	}
	for _, d := range drives {
		_, pass, err := readStickKey(d) // proves the stick's passphrase; the root gets the same one
		if err != nil {
			return err
		}
		if err := writeRootFile(filepath.Join(d, usbDir, rootKeyFile), key, pass, DefaultArgon2); err != nil {
			return fmt.Errorf("%s: %w", driveName(d), err)
		}
		fmt.Printf("%s: policy root written and read back.\n", driveName(d))
	}
	rk, err := rootKeyOf(key)
	if err != nil {
		return err
	}
	fmt.Printf("\nYour policy root: %s\n", rk.pin())
	if len(drives) == 1 {
		fmt.Println("Only one stick is plugged in. Plug the other and run `p3sig root init` again: it copies this root, it does not make a new one.")
	}
	fmt.Println("Next: make it your account's root. If your account has a root already (`p3sig root status`), hand it over:\n" +
		"  p3sig root rotate --old-root-key usb --new-root-key root\nOtherwise: p3sig policy root --root-key root")
	return nil
}

type rotateResult struct {
	Version                int64
	PrevPin, NewPin        string
	Delegations, Freshness int
	Revocations            int64
}

// rootRotate: handover old -> next on the server, then re-sign under next
// everything the old root had signed that is still live.
func rootRotate(call policyCall, old, next rootKey, expires int64, now time.Time) (rotateResult, error) {
	var res rotateResult
	var st policyStatus
	if err := call("getPolicyStatus", nil, &st); err != nil {
		return res, err
	}
	cur := firstNonEmpty(st.RootPQPin, st.RootFP)
	if cur == "" {
		return res, errors.New("no policy root on this account yet: publish one with `p3sig policy root --root-key root`")
	}
	if old.pin() != cur && ssh.FingerprintSHA256(old.SSH.PublicKey()) != st.RootFP {
		return res, fmt.Errorf("--old-root-key is %s, not this account's root %s", old.pin(), cur)
	}
	if st.RootPQPin == "" {
		old.PQ = nil // a classical root signs classically; the server refuses an old_hybrid it did not ask for
	}
	if next.pin() == old.pin() || ssh.FingerprintSHA256(next.SSH.PublicKey()) == st.RootFP {
		return res, errors.New("the new root is the current root")
	}
	if next.PQ == nil {
		return res, errors.New("the new root must be post-quantum (a seed-holding root file from `p3sig root init`)")
	}
	var ttl time.Duration
	if expires > 0 {
		ttl = time.Unix(expires, 0).Sub(now)
	}
	h, err := signHandover(old, next, st.Account, st.RootVersion+1, now, ttl)
	if err != nil {
		return res, err
	}
	form := url.Values{"payload": {h.Payload}, "old_sig": {h.OldSig}, "new_sig": {h.NewSig}}
	if h.OldHybrid != "" {
		form.Set("old_hybrid", h.OldHybrid)
	}
	if h.NewHybrid != "" {
		form.Set("new_hybrid", h.NewHybrid)
	}
	if err := call("policyRootHandover", form, nil); err != nil {
		return res, fmt.Errorf("handover refused: %w", err)
	}
	res.Version, res.PrevPin, res.NewPin = st.RootVersion+1, old.pin(), next.pin()

	// Re-sign under the new root (its hybrid key co-signs: the root is now PQ).
	for _, d := range st.Delegations {
		if d.Revoked || (d.Expires > 0 && d.Expires <= now.Unix()) {
			continue
		}
		if d.DeviceKey == "" {
			return res, fmt.Errorf("server did not return the key of delegation %s; re-delegate it with `p3sig policy delegate --root-key root`", d.DeviceFP)
		}
		if _, err := policyDelegate(call, next.SSH, next.PQ, d.DeviceKey, d.Label, d.Expires, now); err != nil {
			return res, fmt.Errorf("re-delegating %s: %w", d.DeviceFP, err)
		}
		res.Delegations++
	}
	for _, k := range st.FreshnessKeys {
		if k.Revoked || (k.Expires > 0 && k.Expires <= now.Unix()) || k.Key == "" {
			continue
		}
		if _, err := policyFreshnessDelegate(call, next.SSH, next.PQ, k.Key, k.Label, k.Expires, now); err != nil {
			return res, fmt.Errorf("re-delegating freshness key %s: %w", k.KeyFP, err)
		}
		res.Freshness++
	}
	if st.RevocationsVersion > 0 {
		var revoked []string
		for _, d := range st.Delegations {
			if d.Revoked {
				revoked = append(revoked, d.DeviceFP)
			}
		}
		for _, k := range st.FreshnessKeys {
			if k.Revoked {
				revoked = append(revoked, k.KeyFP)
			}
		}
		v, err := resignRevocations(call, next, st.Account, st.RevocationsVersion+1, revoked)
		if err != nil {
			return res, fmt.Errorf("re-signing the revocation list: %w", err)
		}
		res.Revocations = v
	}
	return res, nil
}

func resignRevocations(call policyCall, root rootKey, account string, version int64, revoked []string) (int64, error) {
	seen := map[string]bool{}
	r := Revocations{Account: account, Version: version}
	for _, fp := range revoked {
		if !seen[fp] {
			seen[fp] = true
			r.Revoked = append(r.Revoked, fp)
		}
	}
	b, err := signRevocations(root.SSH, r)
	if err != nil {
		return 0, err
	}
	if err := cosignVault(&b, ctxRevocations, root.PQ); err != nil {
		return 0, err
	}
	return version, putBlob(call, "revocations", b, nil)
}

func describeRoot(st policyStatus) string {
	if st.RootFP == "" {
		return "No policy root yet. Set one up with `p3sig root init` when you first sign policy.\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Policy root (proves policies are yours; kept offline, rarely used)\n  version: v%d\n  ssh fingerprint: %s\n", st.RootVersion, st.RootFP)
	if st.RootPQPin != "" {
		fmt.Fprintf(&b, "  post-quantum pin: %s\n", st.RootPQPin)
	} else {
		b.WriteString("  classical (Ed25519 only): rotate to a separate post-quantum root with `p3sig root init` + `p3sig root rotate`\n")
	}
	return b.String()
}
