package main

// Task #2982: cross-app unwrap, secret names, stale principals, policy versions.

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"
)

// signAs builds a request from app/priv carrying wrapB64.
func signAs(t *testing.T, app string, priv ed25519.PrivateKey, ts int64, wrapB64 string) ksRequest {
	t.Helper()
	replyPub, _, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrap, _ := base64.StdEncoding.DecodeString(wrapB64)
	reply := base64.StdEncoding.EncodeToString(replyPub[:])
	sig := ed25519.Sign(priv, ksSigMessage(app, ts, wrap, reply))
	return ksRequest{App: app, TS: ts, Wrap: wrapB64, Reply: reply, Sig: base64.StdEncoding.EncodeToString(sig)}
}

func oneWrap(b *ksBundle) string {
	for _, w := range b.Wraps {
		return w
	}
	return ""
}

func TestKeyserverCrossAppUnwrapRefused(t *testing.T) {
	f := newKSFixture(t)
	otherPub, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	f.srv.cfg().Apps["other"] = ksApp{Key: base64.StdEncoding.EncodeToString(otherPub), IPs: []string{"203.0.113.7"}}

	// The owner app still opens its own bound wrap.
	if _, err := f.srv.unwrap(signAs(t, "pilot", f.appPriv, f.now.Unix(), oneWrap(f.bundle)), "203.0.113.7"); err != nil {
		t.Fatalf("own bound wrap: %v", err)
	}
	// Another allowlisted app, same egress IP, presenting pilot's wrap: refused.
	_, err := f.srv.unwrap(signAs(t, "other", otherPriv, f.now.Unix(), oneWrap(f.bundle)), "203.0.113.7")
	if err == nil || !strings.Contains(err.Error(), "another app") {
		t.Fatalf("cross-app unwrap must be refused, got %v", err)
	}

	// An unbound (legacy) wrap: refused while two apps are allowlisted…
	legacy, err := sealKSBundle(f.values, [][]byte{f.chip.PublicKey().Bytes()}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.unwrap(signAs(t, "other", otherPriv, f.now.Unix(), oneWrap(legacy)), "203.0.113.7"); err == nil {
		t.Fatal("unbound wrap with two apps allowlisted must be refused")
	}
	// …and accepted again with one app.
	delete(f.srv.cfg().Apps, "other")
	if _, err := f.srv.unwrap(signAs(t, "pilot", f.appPriv, f.now.Unix(), oneWrap(legacy)), "203.0.113.7"); err != nil {
		t.Fatalf("unbound wrap with a single app: %v", err)
	}

	// Bound to another key server id: refused.
	key := make([]byte, 32)
	plain, _ := ksBind("pilot", "AAAAAAAAAAAAAAAA", key)
	w, _ := ksWrapFor(plain, f.chip.PublicKey().Bytes(), nil)
	if _, err := f.srv.unwrap(signAs(t, "pilot", f.appPriv, f.now.Unix(), base64.StdEncoding.EncodeToString(w)), "203.0.113.7"); err == nil || !strings.Contains(err.Error(), "another key server") {
		t.Fatalf("wrap for another key server must be refused, got %v", err)
	}
}

// The chip-sealed ML-KEM seed file is itself a wrap to the chip; /v1/unwrap must never open it.
func TestKeyserverSeedFileNotUnwrappable(t *testing.T) {
	f := newKSFixture(t)
	agree := func(peer []byte) ([]byte, error) {
		p, err := ecdh.P256().NewPublicKey(peer)
		if err != nil {
			return nil, err
		}
		return f.chip.ECDH(p)
	}
	point := f.chip.PublicKey().Bytes()
	path := filepath.Join(t.TempDir(), "keyserver-x.mlkem")
	if _, err := ksLoadMLKEM(path, point, agree, true); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if _, err := f.srv.unwrap(signAs(t, "pilot", f.appPriv, f.now.Unix(), strings.TrimSpace(string(b))), "203.0.113.7"); err == nil {
		t.Fatal("seed file opened through /v1/unwrap")
	}

	// A legacy (untagged) seed file is refused too, and re-sealed with the tag on load.
	dk, _ := mlkem.GenerateKey768()
	pub, _ := ecdh.P256().NewPublicKey(point)
	lw, _ := WrapECDH(dk.Bytes(), pub)
	legacy := base64.StdEncoding.EncodeToString(lw)
	if _, err := f.srv.unwrap(signAs(t, "pilot", f.appPriv, f.now.Unix(), legacy), "203.0.113.7"); err == nil {
		t.Fatal("legacy seed wrap opened through /v1/unwrap")
	}
	lp := filepath.Join(t.TempDir(), "keyserver-l.mlkem")
	os.WriteFile(lp, []byte(legacy+"\n"), 0o600)
	got, err := ksLoadMLKEM(lp, point, agree, false)
	if err != nil || string(got.EncapsulationKey().Bytes()) != string(dk.EncapsulationKey().Bytes()) {
		t.Fatalf("legacy seed load: %v", err)
	}
	nb, _ := os.ReadFile(lp)
	if strings.TrimSpace(string(nb)) == legacy {
		t.Fatal("legacy seed file was not re-sealed with the tag")
	}
	if _, err := ksLoadMLKEM(lp, point, agree, false); err != nil {
		t.Fatalf("re-sealed seed does not load: %v", err)
	}
}

func TestSecretNameChecks(t *testing.T) {
	for _, ok := range []string{"STRIPE_SECRET_KEY", "_x", "a1"} {
		if err := checkSecretName(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "A=1; curl x|sh; B", "A\nB=2", "1ABC", "A B", "A-B", "$(id)",
		"BASH_ENV", "LD_PRELOAD", "ld_library_path", "DYLD_INSERT_LIBRARIES", "PATH", "IFS", "ENV",
		"BASH_FUNC_x%%", "NODE_OPTIONS", "P3SIG_ROOT", "PYTHONSTARTUP"} {
		if checkSecretName(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSignedFlagsDefaultWithRoot(t *testing.T) {
	t.Setenv("P3SIG_ROOT", "")
	t.Setenv("P3SIG_REQUIRE_SIGNED", "")
	t.Setenv("P3SIG_ALLOW_UNSIGNED", "")
	if _, req := signedFlags(map[string]string{}); req {
		t.Error("no root: signatures should not be forced")
	}
	if _, req := signedFlags(map[string]string{"root": "SHA256:x"}); !req {
		t.Error("pinned root: signatures must be required by default")
	}
	if _, req := signedFlags(map[string]string{"root": "SHA256:x", "allow-unsigned": "true"}); req {
		t.Error("--allow-unsigned should lift the default")
	}
}

func TestWritePrincipalsSetRemovesRevoked(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "principals")
	if err := writePrincipalsSet(dir, map[string]map[string]bool{"alice": {"admin": true}, "bob": {"dev": true}}); err != nil {
		t.Fatal(err)
	}
	if err := writePrincipalsSet(dir, map[string]map[string]bool{"alice": {"admin": true}, "../evil": {"x": true}}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "bob")); !os.IsNotExist(err) {
		t.Fatalf("bob's principals file survived the removal of his last grant: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "alice")); string(b) != "admin\n" {
		t.Fatalf("alice = %q", b)
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(dir), ".principals.*"))
	if len(left) != 0 {
		t.Fatalf("temp dirs left behind: %v", left)
	}
}

func TestFailClosedIfStale(t *testing.T) {
	out := t.TempDir()
	if err := writePrincipalsSet(filepath.Join(out, "principals"), map[string]map[string]bool{"alice": {"admin": true}}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(out, "trusted_user_ca_keys"), []byte("ssh-ed25519 AAAA ca\n"), 0o644)
	exp := time.Unix(1_800_000_000, 0)
	st := policyState{Version: 7, KRLExpires: exp.Unix()}
	if err := failClosedIfStale(out, st, exp.Add(time.Hour)); err != nil {
		t.Fatalf("inside grace: %v", err)
	}
	if err := failClosedIfStale(out, st, exp.Add(policyStaleGrace+time.Minute)); err == nil {
		t.Fatal("past grace must fail closed")
	}
	if _, err := os.Stat(filepath.Join(out, "principals", "alice")); !os.IsNotExist(err) {
		t.Fatal("principals still live after fail-closed")
	}
	if b, _ := os.ReadFile(filepath.Join(out, "trusted_user_ca_keys")); strings.TrimSpace(string(b)) != "" {
		t.Fatal("CA still trusted after fail-closed")
	}
	if _, err := os.Stat(filepath.Join(out, "STALE")); err != nil {
		t.Fatal("no STALE alarm file")
	}
}

func TestCheckPolicyVersion(t *testing.T) {
	st := policyState{Version: 5, PolicyHash: policyPayloadHash("A")}
	if checkPolicyVersion(4, "A", st) == nil {
		t.Error("older accepted")
	}
	if checkPolicyVersion(5, "B", st) == nil {
		t.Error("same version, different content accepted")
	}
	if checkPolicyVersion(5, "A", st) != nil || checkPolicyVersion(6, "B", st) != nil {
		t.Error("identical or newer refused")
	}
}
