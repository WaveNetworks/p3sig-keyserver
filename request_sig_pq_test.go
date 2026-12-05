package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"testing"
)

func TestRequestSigsCarryHybrid(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	m := []byte("pub|1700000000")
	form := url.Values{}
	if err := setRequestSigs(form, key, m); err != nil {
		t.Fatal(err)
	}
	dec := func(k string) []byte { b, _ := base64.StdEncoding.DecodeString(form.Get(k)); return b }
	if !ed25519.Verify(key.Public().(ed25519.PublicKey), m, dec("signature")) {
		t.Fatal("classical signature does not verify")
	}
	hs, _ := NewHybridSigner(key.Seed())
	if err := VerifyHybrid(hs.PublicKey(), m, dec("signature_pq")); err != nil {
		t.Fatal("hybrid signature does not verify:", err)
	}
	if err := VerifyHybrid(hs.PublicKey(), []byte("pub|1700000001"), dec("signature_pq")); err == nil {
		t.Fatal("hybrid verified over another message")
	}
	ho, _ := NewHybridSigner(other.Seed())
	if err := VerifyHybrid(ho.PublicKey(), m, dec("signature_pq")); err == nil {
		t.Fatal("hybrid verified under another key")
	}
	// The published ML-DSA half (publishPqKeys) is the one the request hybrid verifies under.
	_, spk, _, err := pqKeysFor(key)
	if err != nil {
		t.Fatal(err)
	}
	if base64.StdEncoding.EncodeToString(hs.PublicKey()[ed25519.PublicKeySize:]) != spk {
		t.Fatal("request signer ML-DSA key != published sig_pq_public_key")
	}
}

// TestZZEmitHybridGuardFixture writes the fixture p3sig tests/hybrid_guard_test.php checks the
// server's user + machine request guards against:
//
//	P3SIG_HYBRID_GUARD_FIXTURE=../p3sig/tests/fixtures/hybrid_guard.json go test -run TestZZEmitHybridGuardFixture
func TestZZEmitHybridGuardFixture(t *testing.T) {
	out := os.Getenv("P3SIG_HYBRID_GUARD_FIXTURE")
	if out == "" {
		t.Skip("set P3SIG_HYBRID_GUARD_FIXTURE to write the PHP fixture")
	}
	type keyFx struct {
		PublicKey      string `json:"public_key"`
		SigPqPublicKey string `json:"sig_pq_public_key"`
	}
	type reqFx struct {
		Message     string `json:"message"`
		Signature   string `json:"signature"`
		SignaturePq string `json:"signature_pq"`
	}
	mk := func() (ed25519.PrivateKey, keyFx) {
		_, k, _ := ed25519.GenerateKey(rand.Reader)
		_, spk, _, err := pqKeysFor(k)
		if err != nil {
			t.Fatal(err)
		}
		return k, keyFx{base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey)), spk}
	}
	sign := func(k ed25519.PrivateKey, m string) reqFx {
		f := url.Values{}
		if err := setRequestSigs(f, k, []byte(m)); err != nil {
			t.Fatal(err)
		}
		return reqFx{m, f.Get("signature"), f.Get("signature_pq")}
	}
	a, ka := mk()
	b, kb := mk()
	fx := map[string]any{
		"key_a": ka, "key_b": kb,
		"user_a":          sign(a, ka.PublicKey+"|1700000000"),
		"machine_a":       sign(a, "m-fixture-01|1700000000"),
		"user_b_as_a":     sign(b, ka.PublicKey+"|1700000000"), // key B signing A's message: refused under A
		"user_a_other_ts": sign(a, ka.PublicKey+"|1700000001"),
	}
	// addMyVaultKey proof: A (pq=1) adds B, signed by the CLI's own setAddKeySigs.
	af := url.Values{}
	if err := setAddKeySigs(af, a, kb.PublicKey, "1700000000"); err != nil {
		t.Fatal(err)
	}
	fx["add_key_a"] = reqFx{"p3sig-add-key|" + kb.PublicKey + "|1700000000", af.Get("add_sig"), af.Get("add_sig_pq")}
	j, _ := json.MarshalIndent(fx, "", " ")
	if err := os.WriteFile(out, j, 0o644); err != nil {
		t.Fatal(err)
	}
}
