package main

// Signed key-server allowlist (task #2983 step 1).
//
// Until now keyserver.json carried the list of apps the key server unwraps for,
// typed in by hand. Nothing tied that list to the owner's p3sig account: whoever
// could edit the file could add an app. Now the allowlist is a blob signed the
// same way as machine policies (docs/signed-policy.md): a device the account's
// policy root delegated signs it, the server only stores it, and the key server
// pins the root (same pin + handover chain the agents use) and verifies:
//
//	root pin → handover chain → revocations → delegation → signature →
//	account → this key server's id → version ≥ last applied → expiry.
//
// Once a root is pinned, `apps` in keyserver.json is IGNORED (logged loudly):
// the only way to change who can unlock is a newer signed allowlist, which needs
// the owner's signing device. keyserver.json keeps local settings only (listen
// label, events file, client-ip header).
//
// Files, next to keyserver.json:
//
//	keyserver-policy.json        the signed bundle last applied (SignedPolicy with keyserver_allowlist)
//	keyserver-policy-state.json  the pin, root handover position, versions (policyState)

import (
	"bufio"
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/ssh"
)

const (
	ctxKSAllowlist     = "p3sig-keyserver-allowlist-v1\n"
	ksPolicyFile       = "keyserver-policy.json"
	ksPolicyStateFile  = "keyserver-policy-state.json"
	ksPolicyFileMode   = 0o644 // app public keys and IPs only; the service user must read it
	ksMaxAllowlistApps = 256
)

// KeyserverAllowlist: who may ask THIS key server to unwrap. Signed by a device
// the account's root delegated (the daily dongle), so it changes only when the
// owner signs.
type KeyserverAllowlist struct {
	Account string           `json:"account"` // "user:<id>"
	Server  string           `json:"server"`  // ksServerID of this key server's chip point
	Label   string           `json:"label,omitempty"`
	Version int64            `json:"version"`
	Issued  int64            `json:"issued"`
	Expires int64            `json:"expires,omitempty"` // 0 = until replaced
	Apps    map[string]ksApp `json:"apps"`              // opaque app id → app key + allowed IPs
}

func signKSAllowlist(device ssh.Signer, a KeyserverAllowlist) (signedBlob, error) {
	return signBlob(device, ctxKSAllowlist, a)
}

func validateKSApps(where string, apps map[string]ksApp) error {
	if len(apps) > ksMaxAllowlistApps {
		return fmt.Errorf("%s: %d apps (max %d)", where, len(apps), ksMaxAllowlistApps)
	}
	for id, a := range apps {
		if id == "" {
			return fmt.Errorf("%s: empty app id", where)
		}
		if k, err := base64.StdEncoding.DecodeString(a.Key); err != nil || len(k) != 32 {
			return fmt.Errorf("%s: app %q: key is not a base64 Ed25519 public key", where, id)
		}
		for _, ip := range a.IPs {
			if !validIP(ip) {
				return fmt.Errorf("%s: app %q: %q is not an IP address", where, id, ip)
			}
		}
	}
	return nil
}

// ksAllowlistAccount reads the account before the signature is checked, only to
// walk the root chain; the blob itself is verified under the reached root.
func ksAllowlistAccount(sp *SignedPolicy) string {
	if sp.KeyserverAllowlist == nil {
		return ""
	}
	raw, _ := base64.StdEncoding.DecodeString(sp.KeyserverAllowlist.Payload)
	var v struct {
		Account string `json:"account"`
	}
	_ = json.Unmarshal(raw, &v)
	return v.Account
}

// verifyKSAllowlist verifies sp.KeyserverAllowlist for the key server `server`
// under pin and the last accepted state. It returns the allowlist and the state
// to persist. Every failure returns an error and nothing to apply.
func verifyKSAllowlist(sp *SignedPolicy, pin, server string, st policyState, now time.Time) (*KeyserverAllowlist, policyState, error) {
	if sp == nil || sp.KeyserverAllowlist == nil || sp.KeyserverAllowlist.Payload == "" {
		return nil, st, errors.New("no keyserver_allowlist in the bundle")
	}
	if pin == "" {
		return nil, st, errors.New("no root pinned (p3sig keyserver policy apply --root <your policy root fingerprint>)")
	}
	pin, st2, err := followRootChain(sp, pin, st, ksAllowlistAccount(sp), now)
	if err != nil {
		return nil, st, fmt.Errorf("root chain: %w", err)
	}
	root, revoked, err := verifyRootAndRevocations(sp, pin, st2)
	if err != nil {
		return nil, st, err
	}
	signer, err := parseKey(sp.Signer)
	if err != nil {
		return nil, st, fmt.Errorf("signer key: %w", err)
	}
	signerFP := ssh.FingerprintSHA256(signer)
	if revoked[signerFP] {
		return nil, st, fmt.Errorf("signing device %s has been revoked", signerFP)
	}
	accounts, err := liveDelegations(root, sp.Chain, signerFP, now)
	if err != nil {
		return nil, st, err
	}
	var a KeyserverAllowlist
	if err := openSignedBlob(signer, ctxKSAllowlist, *sp.KeyserverAllowlist, &a); err != nil {
		return nil, st, fmt.Errorf("allowlist: %w", err)
	}
	if err := policyPQ(sp, pin, ctxKSAllowlist, *sp.KeyserverAllowlist); err != nil {
		return nil, st, fmt.Errorf("allowlist: %w", err)
	}
	if !accounts[a.Account] {
		return nil, st, fmt.Errorf("device %s is not delegated for account %q", signerFP, a.Account)
	}
	if a.Server != server {
		return nil, st, fmt.Errorf("allowlist is for key server %q, this one is %q", a.Server, server)
	}
	if err := checkPolicyVersion(a.Version, sp.KeyserverAllowlist.Payload, st2); err != nil {
		return nil, st, fmt.Errorf("allowlist %w", err)
	}
	if a.Expires != 0 && now.Unix() >= a.Expires {
		// Freshness (#2631 timestamp role): the root-delegated freshness key may
		// vouch that THIS signed allowlist (hash + version) is still current, so
		// a short expiry costs no dongle touch. A withheld newer allowlist (an app
		// removed) stops being vouched for and the old one lapses.
		why := errors.New("no freshness statement")
		if sp.Freshness != nil {
			t := freshnessTarget{a.Account, ksFreshnessGroup(a.Server), ksAllowlistHash(*sp.KeyserverAllowlist), a.Version}
			exp, ferr := verifyFreshness(sp, root, revoked, t, now)
			if ferr == nil {
				if fpq, _, perr := pinnedRootPQ(sp, pin); perr != nil {
					ferr = perr
				} else {
					ferr = checkChainPQ(fpq, ctxFreshnessDelegation, sp.FreshnessChain, "freshness delegation")
				}
			}
			if ferr == nil && exp > now.Unix() {
				why = nil
			} else if ferr != nil {
				why = ferr
			}
		}
		if why != nil {
			return nil, st, fmt.Errorf("allowlist v%d expired %s (freshness refused: %v)", a.Version, time.Unix(a.Expires, 0).UTC().Format(time.RFC3339), why)
		}
	}
	if a.Apps == nil {
		a.Apps = map[string]ksApp{}
	}
	if err := validateKSApps("allowlist", a.Apps); err != nil {
		return nil, st, err
	}
	next := st2
	next.RootFP = pin
	if next.RootOrigin == "" {
		next.RootOrigin = pin
	}
	next.Version = a.Version
	next.PolicyHash = policyPayloadHash(sp.KeyserverAllowlist.Payload)
	next.Format = "keyserver"
	if sp.Revocations != nil {
		var r Revocations
		if b, err := base64.StdEncoding.DecodeString(sp.Revocations.Payload); err == nil && json.Unmarshal(b, &r) == nil {
			next.RevocationsVersion = r.Version
		}
	}
	return &a, next, nil
}

// ksFreshnessGroup is the freshness "group" naming one key server's allowlist,
// so a statement for a machine policy group can never keep an allowlist alive.
func ksFreshnessGroup(server string) string { return "keyserver:" + server }

// ksAllowlistHash binds a freshness statement to the exact signed allowlist bytes
// (same rule as accountPolicyHash: sha256(context || payload)).
func ksAllowlistHash(b signedBlob) string {
	payload, _ := base64.StdEncoding.DecodeString(b.Payload)
	h := sha256.Sum256(append([]byte(ctxKSAllowlist), payload...))
	return "sha256:" + hex.EncodeToString(h[:])
}

func ksPolicyPaths(configPath string) (bundle, state string) {
	d := filepath.Dir(configPath)
	return filepath.Join(d, ksPolicyFile), filepath.Join(d, ksPolicyStateFile)
}

func loadKSPolicyState(path string) (policyState, error) {
	var st policyState
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, fmt.Errorf("%s: %w", path, err)
	}
	return st, nil
}

// ksResolveApps sets cfg.Apps from the signed allowlist when a root is pinned.
// Not pinned: the hand-edited list is used, with a warning (legacy, until the
// owner applies the first signed allowlist). Pinned: hand-added apps are
// ignored, and a missing or failing signed allowlist means NO apps (fail closed).
func ksResolveApps(cfg *ksConfig, configPath, server string, now time.Time) error {
	bundlePath, statePath := ksPolicyPaths(configPath)
	st, err := loadKSPolicyState(statePath)
	if err != nil {
		cfg.Apps = map[string]ksApp{}
		return fmt.Errorf("policy state unreadable, serving NO apps: %w", err)
	}
	if st.RootFP == "" {
		if len(cfg.Apps) > 0 {
			log.Printf("keyserver: WARNING allowlist is hand-edited in %s and not signed by your policy root; apply a signed one: p3sig keyserver policy apply --root <fp> --file <bundle>", configPath)
		}
		return nil
	}
	if n := len(cfg.Apps); n > 0 {
		log.Printf("keyserver: IGNORING %d hand-added app(s) in %s: root %s is pinned, only the signed allowlist counts", n, configPath, st.RootFP)
	}
	cfg.Apps = map[string]ksApp{}
	b, err := os.ReadFile(bundlePath)
	if err != nil {
		return fmt.Errorf("root pinned but no signed allowlist (%v): serving NO apps", err)
	}
	var sp SignedPolicy
	if err := json.Unmarshal(b, &sp); err != nil {
		return fmt.Errorf("%s: %w: serving NO apps", bundlePath, err)
	}
	a, _, err := verifyKSAllowlist(&sp, st.RootFP, server, st, now)
	if err != nil {
		return fmt.Errorf("signed allowlist REFUSED (%v): serving NO apps", err)
	}
	cfg.Apps = a.Apps
	log.Printf("keyserver: signed allowlist v%d (%s, root %s): %d app(s)", a.Version, a.Account, st.RootFP, len(a.Apps))
	return nil
}

// ─── CLI: p3sig keyserver policy apply | show ───────────────────────────────

func cmdKeyserverPolicy(args []string) error {
	if len(args) < 1 {
		return errors.New("keyserver policy needs a subcommand: sign | apply | pull | show")
	}
	f := parseFlags(args[1:])
	if args[0] == "sign" { // runs where the owner's dongle is, not on the key server
		return cmdKeyserverPolicySign(f, os.Stdin, os.Stdout)
	}
	path, err := ksConfigPath(f)
	if err != nil {
		return err
	}
	switch args[0] {
	case "apply":
		return cmdKeyserverPolicyApply(f, path, os.Stdout)
	case "pull":
		return cmdKeyserverPolicyPull(f, path, os.Stdout)
	case "show":
		return cmdKeyserverPolicyShow(f, path, os.Stdout)
	}
	return fmt.Errorf("unknown keyserver policy subcommand %q", args[0])
}

// ─── p3sig keyserver policy sign (task #2983 step 2) ─────────────────────────
//
// The Apps page is the only writer of the allowlist: the server drafts it from
// the page rows (keyserverAllowlistDraft), the owner reviews it here, the
// delegated dongle signs exactly what was shown (plus the vault's hybrid
// co-signature under a post-quantum root), keyserverAllowlistPut stores it, and
// the getSignedPolicy-shaped envelope that `policy apply` takes is written out.

type ksDraft struct {
	Payload        string   `json:"payload"`
	Skipped        []string `json:"skipped"`
	Stale          bool     `json:"stale"`
	CurrentVersion int64    `json:"current_version"`
}

// decodeKSDraft decodes the server's draft strictly, so the server cannot slip in
// a field the reviewer did not see.
func decodeKSDraft(d ksDraft) (KeyserverAllowlist, error) {
	var a KeyserverAllowlist
	raw, err := base64.StdEncoding.DecodeString(d.Payload)
	if err != nil {
		return a, fmt.Errorf("draft payload: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return a, fmt.Errorf("draft allowlist: %w", err)
	}
	if a.Account == "" || a.Server == "" || a.Version < 1 {
		return a, errors.New("draft allowlist: account, server and version are required")
	}
	if a.Version <= d.CurrentVersion {
		return a, fmt.Errorf("draft allowlist v%d is not newer than the stored v%d", a.Version, d.CurrentVersion)
	}
	return a, validateKSApps("draft allowlist", a.Apps)
}

func describeKSAllowlist(keyserverID string, a KeyserverAllowlist, skipped []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Key server %s (id %s), account %s, allowlist v%d\n", keyserverID, a.Server, a.Account, a.Version)
	if a.Expires > 0 {
		fmt.Fprintf(&b, "  expires %s\n", time.Unix(a.Expires, 0).UTC().Format(time.RFC3339))
	}
	ids := make([]string, 0, len(a.Apps))
	for id := range a.Apps {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids) == 0 {
		b.WriteString("  NO apps: this key server will unlock nothing.\n")
	}
	for _, id := range ids {
		ips := "ANY address"
		if len(a.Apps[id].IPs) > 0 {
			ips = strings.Join(a.Apps[id].IPs, ", ")
		}
		fmt.Fprintf(&b, "  app %s may unlock from %s\n", id, ips)
	}
	for _, s := range skipped {
		fmt.Fprintf(&b, "  not included (no app key yet): %s\n", s)
	}
	return b.String()
}

// ksAllowlistSign: draft → review → sign → store → envelope. Returns the signed
// version (0 when declined) and the envelope JSON.
func ksAllowlistSign(call policyCall, dev ssh.Signer, vault *HybridSigner, keyserverID string, expiresHours int, review func(string) bool) (int64, []byte, error) {
	ks := url.Values{"keyserver_id": {keyserverID}}
	draft := url.Values{"keyserver_id": {keyserverID}}
	if expiresHours > 0 { // short expiry, kept live by the freshness key (policy refresh --group keyserver:<id>)
		draft.Set("expires_hours", strconv.Itoa(expiresHours))
	}
	var d ksDraft
	if err := call("keyserverAllowlistDraft", draft, &d); err != nil {
		return 0, nil, err
	}
	a, err := decodeKSDraft(d)
	if err != nil {
		return 0, nil, err
	}
	if expiresHours == 0 && a.Expires != 0 || expiresHours > 0 && (a.Expires == 0 || a.Expires > time.Now().Add(time.Duration(expiresHours)*time.Hour+time.Hour).Unix()) {
		return 0, nil, fmt.Errorf("draft expiry %d does not match --expires-hours %d — not signing", a.Expires, expiresHours)
	}
	if !review(describeKSAllowlist(keyserverID, a, d.Skipped)) {
		return 0, nil, nil
	}
	b, err := signKSAllowlist(dev, a)
	if err != nil {
		return 0, nil, err
	}
	pin, err := rootPQPinOf(call)
	if err != nil {
		return 0, nil, err
	}
	if err := pqCosign(pin, vault, &b, ctxKSAllowlist); err != nil {
		return 0, nil, err
	}
	put := url.Values{"keyserver_id": {keyserverID}, "payload": {b.Payload}, "sig": {b.Sig}, "signer": {authorizedKey(dev.PublicKey())}}
	if b.HybridSig != "" {
		put.Set("hybrid_sig", b.HybridSig)
	}
	if err := call("keyserverAllowlistPut", put, nil); err != nil {
		return 0, nil, err
	}
	var env json.RawMessage
	if err := call("getKeyserverAllowlist", ks, &env); err != nil {
		return a.Version, nil, fmt.Errorf("stored v%d, but fetching the envelope failed: %w", a.Version, err)
	}
	return a.Version, env, nil
}

func cmdKeyserverPolicySign(f map[string]string, stdin io.Reader, out io.Writer) error {
	id := f["keyserver"]
	if id == "" || id == "true" {
		return errors.New("usage: p3sig keyserver policy sign --keyserver ID [--expires-hours 1..720] [--with agent[:SHA256:…]|KEYFILE] [--root-key VAULT] [--out FILE] [--yes]")
	}
	hours := 0 // 0 = valid until replaced
	if h := f["expires-hours"]; h != "" {
		var err error
		if hours, err = strconv.Atoi(h); err != nil || hours < 1 || hours > 720 {
			return errors.New("--expires-hours must be 1..720 (keep it live with: p3sig policy refresh --group keyserver:<server id>)")
		}
	}
	call, keyPath, err := policyCaller(f, true)
	if err != nil {
		return err
	}
	dev, err := loadSigner(firstNonEmpty(f["with"], "agent"))
	if err != nil {
		return fmt.Errorf("--with (key file or agent[:SHA256:…]): %w", err)
	}
	vault := firstVaultHybrid(f["root-key"], keyPath)
	in := bufio.NewReader(stdin)
	v, env, err := ksAllowlistSign(call, dev, vault, id, hours, func(desc string) bool {
		fmt.Fprint(out, desc)
		return f["yes"] == "true" || confirm(in, "Sign this allowlist?")
	})
	if err != nil {
		return err
	}
	if v == 0 {
		fmt.Fprintln(out, "not signed.")
		return nil
	}
	dst := firstNonEmpty(f["out"], "keyserver-policy-v"+strconv.FormatInt(v, 10)+".json")
	if err := writeFileAtomic(dst, append(env, '\n'), ksPolicyFileMode); err != nil {
		return err
	}
	fmt.Fprintf(out, "signed key-server allowlist v%d by %s, stored on p3sig.com, envelope in %s\n", v, ssh.FingerprintSHA256(dev.PublicKey()), dst)
	fmt.Fprintf(out, "On the key server:  p3sig keyserver policy apply --file %s [--root <your policy root fp>]  then reload it\n", filepath.Base(dst))
	return nil
}

// ksLocalServerID: this key server's id from its chip key (or --server for an
// offline check; serve always re-verifies with the chip's real id).
func ksLocalServerID(f map[string]string, cfg *ksConfig) (string, error) {
	if s := f["server"]; s != "" {
		return s, nil
	}
	// --server-pub /etc/p3sig/keyserver.pub: the id from the root-owned public key
	// file, so the root half of the pull timer never opens the TPM as root.
	if p := f["server-pub"]; p != "" && p != "true" {
		b, err := os.ReadFile(p)
		if err != nil {
			return "", err
		}
		return ksServerIDFromPub(string(b))
	}
	ks, err := openKeystore()
	if err != nil {
		return "", err
	}
	point, err := ks.CreateAgreementKey(cfg.Label)
	if err != nil {
		return "", fmt.Errorf("chip key %q: %w (run: p3sig keyserver init)", cfg.Label, err)
	}
	return ksServerID(point), nil
}

func cmdKeyserverPolicyApply(f map[string]string, configPath string, out io.Writer) error {
	src := f["file"]
	if src == "" || src == "true" {
		return errors.New("usage: p3sig keyserver policy apply --file BUNDLE.json [--root SHA256:…|P3PQ…] [--config FILE]")
	}
	var b []byte
	var err error
	if src == "-" {
		b, err = io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	} else {
		b, err = os.ReadFile(src)
	}
	if err != nil {
		return err
	}
	cfg, err := loadKSConfig(configPath)
	if err != nil {
		return err
	}
	bundlePath, statePath := ksPolicyPaths(configPath)
	st, err := loadKSPolicyState(statePath)
	if err != nil {
		return err
	}
	pin := st.RootFP
	if r := f["root"]; r != "" && r != "true" {
		if st.RootFP != "" && r != st.RootFP && r != st.RootOrigin {
			return fmt.Errorf("root %s is already pinned; a different root is refused (a new root comes through a signed handover)", st.RootFP)
		}
		if st.RootFP == "" {
			pin = r
		}
	}
	if pin == "" {
		return errors.New("no root pinned yet: pass --root with the policy root fingerprint shown on p3sig.com (SSH Access / Apps)")
	}
	var sp SignedPolicy
	if err := json.Unmarshal(b, &sp); err != nil {
		return fmt.Errorf("bundle: %w", err)
	}
	server, err := ksLocalServerID(f, cfg)
	if err != nil {
		return err
	}
	a, next, err := verifyKSAllowlist(&sp, pin, server, st, time.Now())
	if err != nil {
		return fmt.Errorf("REFUSED, nothing changed: %w", err)
	}
	if err := ksInstall(bundlePath, statePath, b, next); err != nil {
		return err
	}
	fmt.Fprintf(out, "applied signed allowlist v%d for %s (root %s): %d app(s)\n", a.Version, a.Account, next.RootFP, len(a.Apps))
	if len(cfg.Apps) > 0 {
		fmt.Fprintf(out, "note: %d hand-added app(s) in %s are now ignored; remove the \"apps\" block\n", len(cfg.Apps), configPath)
	}
	fmt.Fprintln(out, "reload the key server to use it: systemctl reload p3sig-keyserver (SIGHUP)")
	return nil
}

func ksInstall(bundlePath, statePath string, bundle []byte, next policyState) error {
	if err := writeFileAtomic(bundlePath, bundle, ksPolicyFileMode); err != nil {
		return err
	}
	sb, _ := json.MarshalIndent(next, "", "  ")
	return writeFileAtomic(statePath, append(sb, '\n'), ksPolicyFileMode)
}

// ─── p3sig keyserver policy pull (task #2983 step 2: the key server fetches it) ─
//
// keyserverPullAllowlist needs no key: p3sig.com seals the envelope of every
// active key-server row with this server id to that row's chip point
// (p3sig_ks_pull_seal: ephemeral P-256 ECDH → HKDF-SHA256 → ChaCha20-Poly1305,
// ad = server id), so only the chip holder can read it, and the key server then
// verifies it under its pinned root exactly like `policy apply`. The route is
// not trusted: a bundle that does not verify is refused and nothing changes.

const ksPullInfo = "p3sig-keyserver-allowlist-pull-v1"

type ksSealedPull struct {
	Eph   string `json:"eph"`
	Nonce string `json:"nonce"`
	Ct    string `json:"ct"`
}

func ksPullOpen(s ksSealedPull, point []byte, serverRef string, agree func([]byte) ([]byte, error)) ([]byte, error) {
	eph, err1 := base64.StdEncoding.DecodeString(s.Eph)
	nonce, err2 := base64.StdEncoding.DecodeString(s.Nonce)
	ct, err3 := base64.StdEncoding.DecodeString(s.Ct)
	if err1 != nil || err2 != nil || err3 != nil || len(eph) != 65 || len(nonce) != chacha20poly1305.NonceSize {
		return nil, errors.New("sealed allowlist: malformed")
	}
	shared, err := agree(eph)
	if err != nil {
		return nil, fmt.Errorf("chip ECDH: %w", err)
	}
	defer zero(shared)
	key, err := hkdf.Key(sha256.New, shared, append(append([]byte{}, eph...), point...), ksPullInfo, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	defer zero(key)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nonce, ct, []byte(serverRef))
	if err != nil {
		return nil, errors.New("sealed allowlist: not sealed to this key server's chip")
	}
	return plain, nil
}

// ksPullPick opens every sealed envelope, verifies each under the pin and returns
// the newest that verifies (bundle bytes, allowlist, state to persist).
func ksPullPick(sealed []ksSealedPull, point []byte, server, pin string, st policyState, agree func([]byte) ([]byte, error), now time.Time) ([]byte, *KeyserverAllowlist, policyState, error) {
	var bestB []byte
	var best *KeyserverAllowlist
	var bestSt policyState
	var errs []string
	for _, s := range sealed {
		b, err := ksPullOpen(s, point, server, agree)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		var sp SignedPolicy
		if err := json.Unmarshal(b, &sp); err != nil {
			errs = append(errs, "bundle: "+err.Error())
			continue
		}
		a, next, err := verifyKSAllowlist(&sp, pin, server, st, now)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if best == nil || a.Version > best.Version {
			bestB, best, bestSt = b, a, next
		}
	}
	if best == nil {
		if len(errs) == 0 {
			return nil, nil, st, errors.New("p3sig.com has no signed allowlist for this key server yet (sign one: p3sig keyserver policy sign --keyserver ID)")
		}
		return nil, nil, st, fmt.Errorf("REFUSED, nothing changed: %s", strings.Join(errs, "; "))
	}
	return bestB, best, bestSt, nil
}

func cmdKeyserverPolicyPull(f map[string]string, configPath string, out io.Writer) error {
	cfg, err := loadKSConfig(configPath)
	if err != nil {
		return err
	}
	bundlePath, statePath := ksPolicyPaths(configPath)
	st, err := loadKSPolicyState(statePath)
	if err != nil {
		return err
	}
	pin := st.RootFP
	if r := f["root"]; r != "" && r != "true" {
		if st.RootFP != "" && r != st.RootFP && r != st.RootOrigin {
			return fmt.Errorf("root %s is already pinned; a different root is refused (a new root comes through a signed handover)", st.RootFP)
		}
		if st.RootFP == "" {
			pin = r
		}
	}
	if pin == "" {
		return errors.New("no root pinned yet: p3sig keyserver policy pull --root <your policy root fingerprint, shown on p3sig.com Apps>")
	}
	ks, err := openKeystore()
	if err != nil {
		return err
	}
	point, err := ks.CreateAgreementKey(cfg.Label)
	if err != nil {
		return fmt.Errorf("chip key %q: %w (run: p3sig keyserver init)", cfg.Label, err)
	}
	server := ksServerID(point)
	var res struct {
		Sealed []ksSealedPull `json:"sealed"`
	}
	if err := postForm(firstNonEmpty(f["url"], os.Getenv("P3SIG_URL"), defaultAPI),
		url.Values{"action": {"keyserverPullAllowlist"}, "server_ref": {server}}, &res); err != nil {
		return err
	}
	b, a, next, err := ksPullPick(res.Sealed, point, server, pin, st,
		func(peer []byte) ([]byte, error) { return ks.Agree(cfg.Label, peer) }, time.Now())
	if err != nil {
		return err
	}
	if dst := f["fetch-only"]; dst != "" && dst != "true" {
		// Timer half 1 (service user, holds the chip): verified here, installed by
		// root with `policy apply --server-pub`, which verifies it again on its own.
		if err := writeFileAtomic(dst, b, ksPolicyFileMode); err != nil {
			return err
		}
		fmt.Fprintf(out, "fetched signed allowlist v%d for %s (verified under %s) to %s\n", a.Version, a.Account, next.RootFP, dst)
		return nil
	}
	// Same allowlist but a newer freshness statement (or chain) still installs:
	// only byte-identical bundles are "already applied".
	if cur, rerr := os.ReadFile(bundlePath); rerr == nil && st.RootFP != "" && a.Version == st.Version &&
		next.PolicyHash == st.PolicyHash && bytes.Equal(cur, b) {
		fmt.Fprintf(out, "signed allowlist v%d is already applied\n", a.Version)
		return nil
	}
	if err := ksInstall(bundlePath, statePath, b, next); err != nil {
		return err
	}
	fmt.Fprintf(out, "pulled signed allowlist v%d for %s (root %s): %d app(s)\n", a.Version, a.Account, next.RootFP, len(a.Apps))
	fmt.Fprintln(out, "reload the key server to use it: systemctl reload p3sig-keyserver (SIGHUP)")
	return nil
}

func cmdKeyserverPolicyShow(f map[string]string, configPath string, out io.Writer) error {
	cfg, err := loadKSConfig(configPath)
	if err != nil {
		return err
	}
	_, statePath := ksPolicyPaths(configPath)
	st, err := loadKSPolicyState(statePath)
	if err != nil {
		return err
	}
	if st.RootFP == "" {
		fmt.Fprintf(out, "trust root: NONE pinned. The allowlist is the hand-edited one in %s (%d app(s)).\n", configPath, len(cfg.Apps))
		fmt.Fprintln(out, "Anyone who can edit that file can add an app. Pin your root: p3sig keyserver policy apply --root <fp> --file <bundle>")
		return nil
	}
	server, err := ksLocalServerID(f, cfg)
	if err != nil {
		server = "(chip unavailable: " + err.Error() + ")"
	}
	res := *cfg
	if err := ksResolveApps(&res, configPath, server, time.Now()); err != nil {
		fmt.Fprintf(out, "trust root: %s (handover v%d)\nSTATUS: %v\n", st.RootFP, st.RootVersion, err)
		return nil
	}
	fmt.Fprintf(out, "trust root: %s (handover v%d)\nkey server: %s\nsigned allowlist: v%d\n", st.RootFP, st.RootVersion, server, st.Version)
	ids := make([]string, 0, len(res.Apps))
	for id := range res.Apps {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		ips := "ANY address"
		if a := res.Apps[id]; len(a.IPs) > 0 {
			ips = fmt.Sprint(a.IPs)
		}
		fmt.Fprintf(out, "  app %s may unlock from %s\n", id, ips)
	}
	if len(cfg.Apps) > 0 {
		fmt.Fprintf(out, "ignored: %d hand-added app(s) in %s\n", len(cfg.Apps), configPath)
	}
	return nil
}

// ksServerIDFromPub reads keyserver.pub in any form an install wrote: the signed
// "<hybrid>.<pop>" line (the proof must verify), a bare hybrid key (ek || point),
// or a bare 65-byte P-256 point from before the ML-KEM half existed.
func ksServerIDFromPub(line string) (string, error) {
	s := strings.Join(strings.Fields(line), "")
	if strings.Contains(s, ".") {
		if err := ksVerifySignedPub(s); err != nil {
			return "", fmt.Errorf("keyserver.pub: %w", err)
		}
		s = s[:strings.Index(s, ".")]
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", fmt.Errorf("keyserver.pub: not base64")
	}
	switch len(raw) {
	case ksHybridPubLen:
		point, _, err := ksSplitPub(raw)
		if err != nil {
			return "", fmt.Errorf("keyserver.pub: %w", err)
		}
		return ksServerID(point), nil
	case 65:
		if raw[0] != 4 {
			return "", fmt.Errorf("keyserver.pub: not an uncompressed P-256 point")
		}
		return ksServerID(raw), nil
	}
	return "", fmt.Errorf("keyserver.pub: %d bytes is neither a hybrid key nor a P-256 point", len(raw))
}
