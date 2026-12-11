package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

const ksTestServer = "srvAAAAAAAAAAAAA"

func ksTestAppKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pub)
}

// ksSigned: a getSignedPolicy-shaped bundle carrying a keyserver allowlist signed by `by`.
func ksSigned(t *testing.T, f *policyFixture, by ssh.Signer, a KeyserverAllowlist, revoked ...ssh.Signer) *SignedPolicy {
	t.Helper()
	sp := f.signed(t, by, 1, f.caKey, revoked...)
	sp.Policy = signedBlob{}
	b, err := signKSAllowlist(by, a)
	if err != nil {
		t.Fatal(err)
	}
	sp.KeyserverAllowlist = &b
	return sp
}

func ksAllow(f *policyFixture, v int64, apps map[string]ksApp) KeyserverAllowlist {
	return KeyserverAllowlist{Account: "7", Server: ksTestServer, Version: v, Issued: f.now.Unix(), Apps: apps}
}

func TestKSAllowlist_VerifyAndRefusals(t *testing.T) {
	f := newPolicyFixture(t)
	apps := map[string]ksApp{"a0123456789abcdef01234567": {Key: ksTestAppKey(t), IPs: []string{"185.146.165.194"}}}

	a, st, err := verifyKSAllowlist(ksSigned(t, f, f.dongle, ksAllow(f, 3, apps)), f.rootFP, ksTestServer, policyState{}, f.now)
	if err != nil || len(a.Apps) != 1 || st.Version != 3 || st.RootFP != f.rootFP {
		t.Fatalf("valid allowlist: %v %+v", err, st)
	}

	cases := map[string]func() (*SignedPolicy, string, policyState){
		"other key server": func() (*SignedPolicy, string, policyState) {
			x := ksAllow(f, 3, apps)
			x.Server = "someoneElse00000"
			return ksSigned(t, f, f.dongle, x), f.rootFP, policyState{}
		},
		"other root": func() (*SignedPolicy, string, policyState) {
			return ksSigned(t, f, f.dongle, ksAllow(f, 3, apps)), ssh.FingerprintSHA256(newSigner(t, false).PublicKey()), policyState{}
		},
		"undelegated signer": func() (*SignedPolicy, string, policyState) {
			sp := ksSigned(t, f, f.dongle, ksAllow(f, 3, apps))
			rogue := newSigner(t, false)
			b, _ := signKSAllowlist(rogue, ksAllow(f, 3, apps))
			sp.KeyserverAllowlist, sp.Signer = &b, authorizedKey(rogue.PublicKey())
			return sp, f.rootFP, policyState{}
		},
		"revoked signer": func() (*SignedPolicy, string, policyState) {
			return ksSigned(t, f, f.dongle, ksAllow(f, 3, apps), f.dongle), f.rootFP, policyState{}
		},
		"other account": func() (*SignedPolicy, string, policyState) {
			x := ksAllow(f, 3, apps)
			x.Account = "8"
			return ksSigned(t, f, f.dongle, x), f.rootFP, policyState{}
		},
		"older version (replay)": func() (*SignedPolicy, string, policyState) {
			return ksSigned(t, f, f.dongle, ksAllow(f, 2, apps)), f.rootFP, st
		},
		"same version, different apps": func() (*SignedPolicy, string, policyState) {
			return ksSigned(t, f, f.dongle, ksAllow(f, 3, map[string]ksApp{})), f.rootFP, st
		},
		"expired": func() (*SignedPolicy, string, policyState) {
			x := ksAllow(f, 4, apps)
			x.Expires = f.now.Add(-time.Minute).Unix()
			return ksSigned(t, f, f.dongle, x), f.rootFP, st
		},
		"tampered payload": func() (*SignedPolicy, string, policyState) {
			sp := ksSigned(t, f, f.dongle, ksAllow(f, 4, apps))
			x := ksAllow(f, 4, map[string]ksApp{"evil": {Key: ksTestAppKey(t)}})
			raw, _ := json.Marshal(x)
			sp.KeyserverAllowlist.Payload = base64.StdEncoding.EncodeToString(raw)
			return sp, f.rootFP, st
		},
		"bad app key": func() (*SignedPolicy, string, policyState) {
			return ksSigned(t, f, f.dongle, ksAllow(f, 4, map[string]ksApp{"x": {Key: "bm90IGEga2V5"}})), f.rootFP, st
		},
		"no pin": func() (*SignedPolicy, string, policyState) {
			return ksSigned(t, f, f.dongle, ksAllow(f, 4, apps)), "", policyState{}
		},
	}
	for name, mk := range cases {
		sp, pin, prev := mk()
		if _, _, err := verifyKSAllowlist(sp, pin, ksTestServer, prev, f.now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The identical bundle again (serve re-verifies on every start/SIGHUP) passes.
	sp := ksSigned(t, f, f.dongle, ksAllow(f, 3, apps))
	if _, st1, err := verifyKSAllowlist(sp, f.rootFP, ksTestServer, policyState{}, f.now); err != nil {
		t.Fatal(err)
	} else if _, _, err := verifyKSAllowlist(sp, f.rootFP, ksTestServer, st1, f.now); err != nil {
		t.Fatalf("same bundle again: %v", err)
	}
}

// The done-when test of task #2983: once a root is pinned, an app typed into
// keyserver.json by hand is ignored; only the signed allowlist counts.
func TestKSAllowlist_HandAddedEntryIgnoredOncePinned(t *testing.T) {
	f := newPolicyFixture(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "keyserver.json")
	signedApp := "a0123456789abcdef01234567"
	hand := map[string]any{"label": "keyserver", "apps": map[string]any{
		"p3sig-pilot": map[string]any{"key": ksTestAppKey(t), "ips": []string{"185.146.165.194"}},
	}}
	raw, _ := json.Marshal(hand)
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Not pinned: the hand list is what runs (legacy), so nothing breaks before the owner applies one.
	cfg, err := loadKSConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := ksResolveApps(cfg, cfgPath, ksTestServer, f.now); err != nil || len(cfg.Apps) != 1 {
		t.Fatalf("unpinned: %v %v", err, cfg.Apps)
	}

	// Apply a signed allowlist (pins the root).
	sp := ksSigned(t, f, f.dongle, ksAllow(f, 1, map[string]ksApp{signedApp: {Key: ksTestAppKey(t), IPs: []string{"185.146.165.194"}}}))
	bundle := filepath.Join(dir, "in.json")
	b, _ := json.Marshal(sp)
	_ = os.WriteFile(bundle, b, 0o600)
	var out bytes.Buffer
	if err := cmdKeyserverPolicyApply(map[string]string{"file": bundle, "root": f.rootFP, "server": ksTestServer}, cfgPath, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "now ignored") {
		t.Errorf("apply should say the hand list is ignored: %s", out.String())
	}

	cfg, _ = loadKSConfig(cfgPath)
	if err := ksResolveApps(cfg, cfgPath, ksTestServer, f.now); err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg.Apps["p3sig-pilot"]; ok || len(cfg.Apps) != 1 {
		t.Fatalf("hand-added app still served: %v", cfg.Apps)
	}
	if _, ok := cfg.Apps[signedApp]; !ok {
		t.Fatalf("signed app missing: %v", cfg.Apps)
	}
	// And the unwrap path refuses it as an unknown app.
	s := newKeyServer(cfg, nil)
	if _, err := s.unwrap(ksRequest{App: "p3sig-pilot"}, "185.146.165.194"); err == nil || !strings.Contains(err.Error(), "unknown app") {
		t.Fatalf("hand-added app not refused: %v", err)
	}

	// Pinned to a different root: refused, nothing changes.
	other := newPolicyFixture(t)
	sp2 := ksSigned(t, other, other.dongle, ksAllow(other, 9, nil))
	b2, _ := json.Marshal(sp2)
	_ = os.WriteFile(bundle, b2, 0o600)
	if err := cmdKeyserverPolicyApply(map[string]string{"file": bundle, "root": other.rootFP, "server": ksTestServer}, cfgPath, &out); err == nil {
		t.Fatal("a second root was accepted")
	}
	if err := cmdKeyserverPolicyApply(map[string]string{"file": bundle, "server": ksTestServer}, cfgPath, &out); err == nil {
		t.Fatal("a bundle under another root was accepted")
	}

	// Signed bundle deleted or corrupted while pinned: fail closed (no apps), never back to the hand list.
	bundlePath, _ := ksPolicyPaths(cfgPath)
	_ = os.WriteFile(bundlePath, []byte(`{"root_key":"x"}`), 0o644)
	cfg, _ = loadKSConfig(cfgPath)
	if err := ksResolveApps(cfg, cfgPath, ksTestServer, f.now); err == nil || len(cfg.Apps) != 0 {
		t.Fatalf("corrupt bundle: %v %v", err, cfg.Apps)
	}
	_ = os.Remove(bundlePath)
	cfg, _ = loadKSConfig(cfgPath)
	if err := ksResolveApps(cfg, cfgPath, ksTestServer, f.now); err == nil || len(cfg.Apps) != 0 {
		t.Fatalf("missing bundle: %v %v", err, cfg.Apps)
	}
}
