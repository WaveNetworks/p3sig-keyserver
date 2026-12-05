package main

import (
	"crypto/ed25519"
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
