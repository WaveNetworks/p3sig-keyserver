package main

// Frozen post-quantum vectors (task #2925). The canonical copy lives in
// WaveNetworks/p3sig docs/pq-vectors/pq-vectors.json; testdata/pq-vectors.json is
// a byte-identical copy so this repo's CI needs no sibling checkout.
//
// Regenerate ONLY to create them (they are frozen once published):
//   P3SIG_PQ_VECTORS_WRITE=testdata/pq-vectors.json go test -run TestPQVectors
// Every other run rebuilds them and requires byte equality with the frozen file.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mlkem"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"golang.org/x/crypto/blake2b"
)

type pqVectors struct {
	Spec       string            `json:"spec"`
	Note       string            `json:"note"`
	Derivation []map[string]any  `json:"derivation"`
	SealXWing  []map[string]any  `json:"seal_v2_xwing"`
	SealP256   []map[string]any  `json:"seal_v2_mlkem768_p256"`
	WrapV2     []map[string]any  `json:"device_wrap_v2"`
	HybridSig  []map[string]any  `json:"hybrid_signature"`
	Extra      map[string]string `json:"constants"`
}

// fx returns n deterministic bytes for a named input: BLAKE2b-512 stream of "p3sig/pq-vectors/"+name.
func pqfx(name string, n int) []byte {
	var out []byte
	for i := byte(0); len(out) < n; i++ {
		h, _ := blake2b.New512(nil)
		h.Write([]byte("p3sig/pq-vectors/" + name))
		h.Write([]byte{i})
		out = h.Sum(out)
	}
	return out[:n]
}

func pqhex(b []byte) string { return hex.EncodeToString(b) }

func buildPQVectors(t *testing.T) *pqVectors {
	t.Helper()
	v := &pqVectors{
		Spec: "WaveNetworks/p3sig docs/post-quantum.md (8fb687b)",
		Note: "All hex. Inputs named *_seed/eseed/nonce/m are the fixed randomness; every client must reproduce every output byte for byte.",
		Extra: map[string]string{
			"label_xwing": pqLabelXWing, "label_mldsa65": pqLabelMLDSA, "label_seal": pqLabelSeal,
			"label_p256_kem": pqLabelP256KEM, "label_device_wrap": pqLabelWrapV2, "sig_context": pqSigContext,
		},
	}
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}

	// §3 derivation
	for i, seed := range [][]byte{make([]byte, 32), pqfx("seed-a", 32), pqfx("seed-b", 32)} {
		xs, ms := DerivePQSeeds(seed)
		xk, err := NewXWingKey(xs)
		must(err)
		hk, err := hpke.MLKEM768X25519().NewPrivateKey(xs)
		must(err)
		if !bytes.Equal(hk.PublicKey().Bytes(), xk.PublicKey()) {
			t.Fatal("X-Wing public key differs from Go crypto/hpke MLKEM768X25519")
		}
		hs, err := NewHybridSigner(seed)
		must(err)
		v.Derivation = append(v.Derivation, map[string]any{
			"name": []string{"zero", "a", "b"}[i], "seed": pqhex(seed),
			"xwing_seed": pqhex(xs), "mldsa65_seed": pqhex(ms),
			"ed25519_pk": pqhex(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)),
			"xwing_pk":   pqhex(xk.PublicKey()), "hybrid_sig_pk": pqhex(hs.PublicKey()),
		})
	}

	// §4.1 seal v2, X-Wing: recipient = derived from seed-a
	xsA, _ := DerivePQSeeds(pqfx("seed-a", 32))
	xkA, _ := NewXWingKey(xsA)
	for i, pt := range [][]byte{{}, []byte("correct horse battery staple"), pqfx("pt-1k", 1024)} {
		eseed, nonce := pqfx("xw-eseed-"+string(rune('0'+i)), 64), pqfx("xw-nonce-"+string(rune('0'+i)), 24)
		ss, kct, err := xwingEncapsDerand(xkA.PublicKey(), eseed)
		must(err)
		blob, err := sealV2With(kemXWing, xkA.PublicKey(), eseed, nonce, pt)
		must(err)
		v.SealXWing = append(v.SealXWing, map[string]any{
			"recipient_xwing_seed": pqhex(xsA), "recipient_pk": pqhex(xkA.PublicKey()),
			"eseed": pqhex(eseed), "nonce": pqhex(nonce), "plaintext": pqhex(pt),
			"kem_ciphertext": pqhex(kct), "shared_secret": pqhex(ss), "seal": pqhex(blob),
		})
	}

	// §4.3 seal v2, MLKEM768-P256-hybrid
	mlSeed := pqfx("p256-mlkem-dz", 64)
	dk, err := mlkem.NewDecapsulationKey768(mlSeed)
	must(err)
	chip, err := ecdh.P256().NewPrivateKey(pqfx("p256-chip-scalar", 32))
	must(err)
	hybPub := append(dk.EncapsulationKey().Bytes(), chip.PublicKey().Bytes()...)
	for i, pt := range [][]byte{[]byte("machine secret"), pqfx("pt-300", 300)} {
		eseed := append(pqfx("p256-m-"+string(rune('0'+i)), 32), pqfx("p256-eph-"+string(rune('0'+i)), 32)...)
		nonce := pqfx("p256-nonce-"+string(rune('0'+i)), 24)
		ss, kct, err := p256HybEncapsDerand(hybPub, eseed)
		must(err)
		blob, err := sealV2With(kemMLKEMP256, hybPub, eseed, nonce, pt)
		must(err)
		v.SealP256 = append(v.SealP256, map[string]any{
			"recipient_mlkem_dz": pqhex(mlSeed), "recipient_p256_scalar": pqhex(pqfx("p256-chip-scalar", 32)),
			"recipient_pk": pqhex(hybPub), "eseed": pqhex(eseed), "nonce": pqhex(nonce), "plaintext": pqhex(pt),
			"kem_ciphertext": pqhex(kct), "shared_secret": pqhex(ss), "seal": pqhex(blob),
		})
	}

	// §4.2 device wrap v2
	devML := pqfx("dev-mlkem-dz", 64)
	ddk, err := mlkem.NewDecapsulationKey768(devML)
	must(err)
	dchip, err := ecdh.P256().NewPrivateKey(pqfx("dev-chip-scalar", 32))
	must(err)
	eph, err := ecdh.P256().NewPrivateKey(pqfx("dev-eph-scalar", 32))
	must(err)
	secret := pqfx("seed-a", 32)
	m, nonce := pqfx("dev-m", 32), pqfx("dev-nonce", 12)
	wblob, err := wrapHybridWith(secret, dchip.PublicKey(), ddk.EncapsulationKey(), eph, m, nonce)
	must(err)
	v.WrapV2 = append(v.WrapV2, map[string]any{
		"chip_p256_scalar": pqhex(pqfx("dev-chip-scalar", 32)), "chip_pub": pqhex(dchip.PublicKey().Bytes()),
		"mlkem_dz": pqhex(devML), "mlkem_ek": pqhex(ddk.EncapsulationKey().Bytes()),
		"eph_p256_scalar": pqhex(pqfx("dev-eph-scalar", 32)), "m": pqhex(m), "nonce": pqhex(nonce),
		"secret": pqhex(secret), "wrap": pqhex(wblob),
	})

	// §4.4 hybrid signature (ML-DSA deterministic for the vector; runtime is hedged,
	// verification is identical)
	sA, _ := NewHybridSigner(pqfx("seed-a", 32))
	for i, msg := range [][]byte{{}, []byte(`{"policy":"v2"}`), pqfx("msg-8k", 8192)} {
		sig, err := sA.sign(msg, true)
		must(err)
		edOnly := ed25519.Sign(sA.ed, msg)
		badEd := bytes.Clone(sig)
		badEd[10] ^= 1
		badPQ := bytes.Clone(sig)
		badPQ[len(badPQ)-100] ^= 1
		v.HybridSig = append(v.HybridSig, map[string]any{
			"name": []string{"empty", "policy", "8KiB"}[i],
			"seed": pqhex(pqfx("seed-a", 32)), "pk": pqhex(sA.PublicKey()), "message": pqhex(msg), "sig": pqhex(sig),
			"invalid": []map[string]string{
				{"why": "ed25519 half flipped", "sig": pqhex(badEd)},
				{"why": "ml-dsa half flipped", "sig": pqhex(badPQ)},
				{"why": "ed25519-only v1 signature", "sig": pqhex(edOnly)},
				{"why": "wrong context (ml-dsa half re-signed with empty context)", "sig": pqhex(func() []byte {
					s2, _ := sA.pq.SignDeterministic(msg, nil)
					return append(append([]byte{hybridSigV2}, sig[1:65]...), s2...)
				}())},
			},
		})
	}
	return v
}

func TestPQVectors(t *testing.T) {
	v := buildPQVectors(t)
	got, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if out := os.Getenv("P3SIG_PQ_VECTORS_WRITE"); out != "" {
		if err := os.WriteFile(out, got, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s", out)
		return
	}
	want, err := os.ReadFile("testdata/pq-vectors.json")
	want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")) // a CRLF checkout is not a vector change
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("pq vectors changed: the frozen vectors in testdata/pq-vectors.json no longer reproduce")
	}
}

// TestPQRoundTrips checks the open/verify side against the frozen vectors and
// randomized runtime paths.
func TestPQRoundTrips(t *testing.T) {
	v := buildPQVectors(t)
	xsA, _ := DerivePQSeeds(pqfx("seed-a", 32))
	xkA, _ := NewXWingKey(xsA)
	for _, c := range v.SealXWing {
		blob, _ := hex.DecodeString(c["seal"].(string))
		pt, err := OpenV2(xkA, blob)
		if err != nil || pqhex(pt) != c["plaintext"] {
			t.Fatalf("X-Wing open: %v", err)
		}
		blob[len(blob)-1] ^= 1
		if _, err := OpenV2(xkA, blob); err == nil {
			t.Fatal("tampered seal opened")
		}
	}
	blob, err := SealV2(xkA.PublicKey(), []byte("rt"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := OpenV2(xkA, blob); err != nil || string(pt) != "rt" {
		t.Fatal("random seal round trip")
	}

	dk, _ := mlkem.NewDecapsulationKey768(pqfx("p256-mlkem-dz", 64))
	chip, _ := ecdh.P256().NewPrivateKey(pqfx("p256-chip-scalar", 32))
	agree := func(k *ecdh.PrivateKey) func([]byte) ([]byte, error) {
		return func(e []byte) ([]byte, error) {
			p, err := ecdh.P256().NewPublicKey(e)
			if err != nil {
				return nil, err
			}
			return k.ECDH(p)
		}
	}
	for _, c := range v.SealP256 {
		blob, _ := hex.DecodeString(c["seal"].(string))
		_, ct, err := SealV2KEMCiphertext(blob)
		if err != nil {
			t.Fatal(err)
		}
		ss, err := P256HybridDecapsulate(dk, chip.PublicKey().Bytes(), agree(chip), ct)
		if err != nil {
			t.Fatal(err)
		}
		pt, err := OpenV2WithSecret(blob, ss)
		if err != nil || pqhex(pt) != c["plaintext"] {
			t.Fatalf("P-256 hybrid open: %v", err)
		}
	}

	ddk, _ := mlkem.NewDecapsulationKey768(pqfx("dev-mlkem-dz", 64))
	dchip, _ := ecdh.P256().NewPrivateKey(pqfx("dev-chip-scalar", 32))
	w, _ := hex.DecodeString(v.WrapV2[0]["wrap"].(string))
	sec, err := UnwrapHybrid(w, ddk, agree(dchip))
	if err != nil || pqhex(sec) != v.WrapV2[0]["secret"] {
		t.Fatalf("wrap v2 unwrap: %v", err)
	}
	w2, err := WrapHybrid([]byte("s"), dchip.PublicKey(), ddk.EncapsulationKey())
	if err != nil {
		t.Fatal(err)
	}
	if s, err := UnwrapHybrid(w2, ddk, agree(dchip)); err != nil || string(s) != "s" {
		t.Fatal("random wrap round trip")
	}

	for _, c := range v.HybridSig {
		pk, _ := hex.DecodeString(c["pk"].(string))
		msg, _ := hex.DecodeString(c["message"].(string))
		sig, _ := hex.DecodeString(c["sig"].(string))
		if err := VerifyHybrid(pk, msg, sig); err != nil {
			t.Fatalf("%s: %v", c["name"], err)
		}
		for _, bad := range c["invalid"].([]map[string]string) {
			b, _ := hex.DecodeString(bad["sig"])
			if VerifyHybrid(pk, msg, b) == nil {
				t.Fatalf("%s: accepted invalid (%s)", c["name"], bad["why"])
			}
		}
	}
	s, _ := NewHybridSigner(pqfx("seed-b", 32))
	sig, err := s.Sign([]byte("hedged"))
	if err != nil || VerifyHybrid(s.PublicKey(), []byte("hedged"), sig) != nil {
		t.Fatal("hedged hybrid sign/verify")
	}
}
