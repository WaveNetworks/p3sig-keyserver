package main

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// testdata/ks_pull_vector.json is sealed by p3sig.com's PHP (p3sig_ks_pull_seal) to a
// throwaway P-256 key, so this checks the two sides agree byte for byte (task #2983).
type ksPullVector struct {
	Priv, Point, ServerRef, Plain string
	Sealed                        ksSealedPull
}

func loadKSPullVector(t *testing.T) (ksPullVector, *ecdh.PrivateKey, []byte) {
	t.Helper()
	b, err := os.ReadFile("testdata/ks_pull_vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Priv      string       `json:"priv"`
		Point     string       `json:"point"`
		ServerRef string       `json:"server_ref"`
		Plain     string       `json:"plain"`
		Sealed    ksSealedPull `json:"sealed"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	d, _ := base64.StdEncoding.DecodeString(v.Priv)
	priv, err := ecdh.P256().NewPrivateKey(d)
	if err != nil {
		t.Fatal(err)
	}
	point, _ := base64.StdEncoding.DecodeString(v.Point)
	if ksServerID(point) != v.ServerRef {
		t.Fatalf("server ref: PHP %s, Go %s", v.ServerRef, ksServerID(point))
	}
	return ksPullVector{v.Priv, v.Point, v.ServerRef, v.Plain, v.Sealed}, priv, point
}

func agreeWith(priv *ecdh.PrivateKey) func([]byte) ([]byte, error) {
	return func(peer []byte) ([]byte, error) {
		p, err := ecdh.P256().NewPublicKey(peer)
		if err != nil {
			return nil, err
		}
		return priv.ECDH(p)
	}
}

func TestKSPull_OpensPHPSealedVector(t *testing.T) {
	v, priv, point := loadKSPullVector(t)
	got, err := ksPullOpen(v.Sealed, point, v.ServerRef, agreeWith(priv))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != v.Plain {
		t.Fatalf("got %q want %q", got, v.Plain)
	}
}

func TestKSPull_Refusals(t *testing.T) {
	v, priv, point := loadKSPullVector(t)
	other, _ := ecdh.P256().GenerateKey(nil)
	if _, err := ksPullOpen(v.Sealed, point, v.ServerRef, agreeWith(other)); err == nil {
		t.Fatal("another chip opened it")
	}
	if _, err := ksPullOpen(v.Sealed, point, "AAAAAAAAAAAAAAAA", agreeWith(priv)); err == nil {
		t.Fatal("opened under another server id")
	}
	bad := v.Sealed
	ct, _ := base64.StdEncoding.DecodeString(bad.Ct)
	ct[0] ^= 1
	bad.Ct = base64.StdEncoding.EncodeToString(ct)
	if _, err := ksPullOpen(bad, point, v.ServerRef, agreeWith(priv)); err == nil {
		t.Fatal("tampered ciphertext opened")
	}
	// Opens, but it is not a signed allowlist: pick refuses and changes nothing.
	_, _, _, err := ksPullPick([]ksSealedPull{v.Sealed}, point, v.ServerRef, "SHA256:x", policyState{}, agreeWith(priv), time.Now())
	if err == nil || !strings.Contains(err.Error(), "REFUSED") {
		t.Fatalf("unsigned bundle not refused: %v", err)
	}
	if _, _, _, err := ksPullPick(nil, point, v.ServerRef, "SHA256:x", policyState{}, agreeWith(priv), time.Now()); err == nil {
		t.Fatal("empty pull not reported")
	}
}
