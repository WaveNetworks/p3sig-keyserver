package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The proof publishPqKeys sends is a valid §4.4 hybrid signature over the exact
// message p3sig's pqKeyFunctions.php checks, by the same seed's Ed25519 + ML-DSA-65.
func TestPqKeysForProofVerifies(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	kemB64, spkB64, proofB64, err := pqKeysFor(priv)
	if err != nil {
		t.Fatal(err)
	}
	dec := func(s string) []byte { b, _ := base64.StdEncoding.DecodeString(s); return b }
	kem, spk, proof := dec(kemB64), dec(spkB64), dec(proofB64)
	if len(kem) != xwingPubLen || len(spk) != 1952 {
		t.Fatalf("sizes kem=%d spk=%d", len(kem), len(spk))
	}
	if want, _ := kemPublicKeyB64(priv); want != kemB64 {
		t.Fatal("kem_public_key differs from kemPublicKeyB64")
	}
	ed := []byte(priv.Public().(ed25519.PublicKey))
	hpk := append(append([]byte{}, ed...), spk...)
	if err := VerifyHybrid(hpk, pqKeysMessage(ed, kem, spk), proof); err != nil {
		t.Fatalf("proof refused: %v", err)
	}
	// swapped kem key must not verify
	_, op, _ := ed25519.GenerateKey(nil)
	otherKem, _ := kemPublicKeyB64(op)
	if VerifyHybrid(hpk, pqKeysMessage(ed, dec(otherKem), spk), proof) == nil {
		t.Fatal("proof accepted for a swapped kem key")
	}
}

// Writers seal v2 to a recipient with kem_public_key and classical otherwise; both
// open with the plain Ed25519 key.
func TestSealSecretForPQRecipient(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	edB64 := base64.StdEncoding.EncodeToString(pub)
	kemB64, _ := kemPublicKeyB64(priv)
	for _, kem := range []string{kemB64, ""} {
		c, err := sealSecretFor("hunter2", secretMeta{Label: "DB_PASS"}, "K1", edB64, kem)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := base64.StdEncoding.DecodeString(c.Enc)
		if got := isSealV2(raw); got != (kem != "") {
			t.Fatalf("kem=%v: seal v2=%v", kem != "", got)
		}
		v, err := openSealedBox(c.Enc, priv)
		if err != nil || v != "hunter2" {
			t.Fatalf("open value: %v %q", err, v)
		}
		if m, err := openSecretName(c.Meta, priv); err != nil || m.Label != "DB_PASS" {
			t.Fatalf("open name: %v %+v", err, m)
		}
	}
	// org key wrap to a PQ member opens with the member's key
	_, orgPriv, _ := ed25519.GenerateKey(nil)
	w, err := wrapOrgKeyFor(orgPriv, edB64, kemB64)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := unwrapOrgKey(w, priv); err != nil || !got.Equal(orgPriv) {
		t.Fatalf("unwrap v2 org key: %v", err)
	}
	// wrong key refused
	_, wrong, _ := ed25519.GenerateKey(nil)
	if _, err := openSealedBoxRaw(w, wrong); err == nil {
		t.Fatal("v2 wrap opened with the wrong key")
	}
}

// publishPqKeys posts the four fields with a signed request.
func TestPublishPqKeysRequest(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		got = map[string]string{}
		for k := range r.PostForm {
			got[k] = r.PostForm.Get(k)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": map[string]any{"key_id": "K", "pq": 1, "changed": true}})
	}))
	defer srv.Close()
	changed, err := publishPqKeys(srv.URL, priv)
	if err != nil || !changed {
		t.Fatalf("publish: %v changed=%v", err, changed)
	}
	if got["action"] != "publishPqKeys" || got["kem_public_key"] == "" || got["sig_pq_public_key"] == "" || got["proof"] == "" || got["signature"] == "" {
		t.Fatalf("form: %v", got)
	}
}

// Machine copies (task #2925): a machine key that published its kem gets a seal v2
// signed envelope + name; both open with the plain machine Ed25519 key and verify.
func TestSignedSecretSealV2ToMachine(t *testing.T) {
	f := newPolicyFixture(t)
	mPub, mPriv, _ := ed25519.GenerateKey(rand.Reader)
	mPubB64 := base64.StdEncoding.EncodeToString(mPub)
	kem, err := kemPublicKeyB64(mPriv)
	if err != nil {
		t.Fatal(err)
	}
	me := machineKeyFP(mPub)
	tr, err := newSecretTrust(f.signed(t, f.chip, 1, f.caKey), f.rootFP)
	if err != nil {
		t.Fatal(err)
	}
	s := SignedSecret{Account: "7", SecretID: "s1", Name: "DB_PASS", Value: "hunter2", Recipient: me, Issued: f.now.Unix()}
	v2, err := sealSignedSecret(f.chip, s, mPubB64, kem)
	if err != nil {
		t.Fatal(err)
	}
	classic, _ := sealSignedSecret(f.chip, s, mPubB64, "")
	r2, _ := base64.StdEncoding.DecodeString(v2)
	rc, _ := base64.StdEncoding.DecodeString(classic)
	if len(r2) < len(rc)+1000 {
		t.Fatalf("not a seal v2 (len %d vs classical %d)", len(r2), len(rc))
	}
	plain, err := openSealedBox(v2, mPriv)
	if err != nil {
		t.Fatalf("open v2 machine copy: %v", err)
	}
	if v, err := openSecretValue(plain, "s1", "DB_PASS", me, tr, f.now); err != nil || v != "hunter2" {
		t.Fatalf("verify v2 machine copy: %q %v", v, err)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := openSealedBox(v2, other); err == nil {
		t.Fatal("v2 machine copy opened with another key")
	}
	meta, _ := sealForRecipientRaw([]byte(`{"label":"DB_PASS"}`), mPubB64, kem)
	if m, err := openSecretName(meta, mPriv); err != nil || m.Label != "DB_PASS" {
		t.Fatalf("v2 name: %+v %v", m, err)
	}
}

// The agent publishes its machine key's PQ halves when getSealedSecrets lists it in
// pq_pending (machine-signed request), and not when it is absent.
func TestFetchSecretsPublishesMachinePq(t *testing.T) {
	mPub, mPriv, _ := ed25519.GenerateKey(rand.Reader)
	mPubB64 := base64.StdEncoding.EncodeToString(mPub)
	for _, pending := range []bool{true, false} {
		var actions []string
		var pub map[string]string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			a := r.PostForm.Get("action")
			actions = append(actions, a)
			res := map[string]any{}
			switch a {
			case "getSealedSecrets":
				res = map[string]any{"secrets": []any{}, "count": 0, "pq_pending": []string{}}
				if pending {
					res["pq_pending"] = []string{"other", mPubB64}
				}
			case "publishMachinePqKeys":
				pub = map[string]string{}
				for k := range r.PostForm {
					pub[k] = r.PostForm.Get(k)
				}
				res = map[string]any{"key_id": "K", "pq": 1, "changed": true}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": res})
		}))
		if _, err := fetchSecrets(srv.URL, "M1", mPriv, "", "", false); err != nil {
			t.Fatalf("pending=%v: %v", pending, err)
		}
		srv.Close()
		published := pub != nil
		if published != pending {
			t.Fatalf("pending=%v published=%v actions=%v", pending, published, actions)
		}
		if pending {
			kem, sp, proof := pub["kem_public_key"], pub["sig_pq_public_key"], pub["proof"]
			if pub["machine_id"] != "M1" || pub["public_key"] != mPubB64 || kem == "" || sp == "" || proof == "" || pub["signature"] == "" {
				t.Fatalf("form: %v", pub)
			}
		}
	}
}
