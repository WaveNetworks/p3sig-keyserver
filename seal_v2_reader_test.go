package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// The agent's sealed-box reader also opens seal v2 (task #2925) with the plain
// Ed25519 key: the frozen seals in testdata/pq-vectors.json are sealed to
// derivation "a", the same check P3Crypto runs in docs/pq-vectors/check_sodium.cjs.
func TestSealV2ReaderOpensFrozenVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/pq-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var V struct {
		Derivation []struct {
			Name, Seed string
			XWingPK    string `json:"xwing_pk"`
		} `json:"derivation"`
		Seals []struct {
			Seal, Plaintext string
		} `json:"seal_v2_xwing"`
	}
	if err := json.Unmarshal(raw, &V); err != nil {
		t.Fatal(err)
	}
	var priv, privB ed25519.PrivateKey
	var wantPK string
	for _, d := range V.Derivation {
		s, _ := hex.DecodeString(d.Seed)
		if d.Name == "a" {
			priv, wantPK = ed25519.NewKeyFromSeed(s), d.XWingPK
		}
		if d.Name == "b" {
			privB = ed25519.NewKeyFromSeed(s)
		}
	}
	if priv == nil || privB == nil || len(V.Seals) == 0 {
		t.Fatal("vectors missing derivation a/b or seals")
	}
	pkB64, err := kemPublicKeyB64(priv)
	if err != nil {
		t.Fatal(err)
	}
	pk, _ := base64.StdEncoding.DecodeString(pkB64)
	if hex.EncodeToString(pk) != wantPK {
		t.Fatal("kem_public_key does not match the frozen X-Wing pk")
	}
	for i, c := range V.Seals {
		b, _ := hex.DecodeString(c.Seal)
		got, err := openSealedBoxRaw(base64.StdEncoding.EncodeToString(b), priv)
		if err != nil || hex.EncodeToString(got) != c.Plaintext {
			t.Fatalf("frozen seal %d: %v", i, err)
		}
	}
	// Round trip through the writer, refusals, and the classical box still opens.
	ct, err := sealV2ForKemRaw([]byte("agent round trip"), pkB64)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := openSealedBox(ct, priv); err != nil || got != "agent round trip" {
		t.Fatalf("round trip: %q %v", got, err)
	}
	if _, err := openSealedBoxRaw(ct, privB); err == nil {
		t.Fatal("seal v2 opened with the wrong key")
	}
	bad, _ := base64.StdEncoding.DecodeString(ct)
	bad[len(bad)-1] ^= 1
	if _, err := openSealedBoxRaw(base64.StdEncoding.EncodeToString(bad), priv); err == nil {
		t.Fatal("corrupted seal v2 opened")
	}
	if _, err := sealV2ForKemRaw([]byte("x"), base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))); err == nil {
		t.Fatal("sealed v2 to an Ed25519 key")
	}
	classic, err := sealForKey("classic", base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := openSealedBox(classic, priv); err != nil || got != "classic" {
		t.Fatalf("classical seal: %q %v", got, err)
	}
}
