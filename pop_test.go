package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"os"
	"strings"
	"testing"
)

func popTestKey(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	pt := elliptic.Marshal(elliptic.P256(), k.X, k.Y) //nolint:staticcheck
	return k, ksHybridPub(dk, pt)
}

func rsSigner(k *ecdsa.PrivateKey) func([]byte) ([]byte, error) {
	return func(d []byte) ([]byte, error) {
		h := sha256.Sum256(d)
		r, s, err := ecdsa.Sign(rand.Reader, k, h[:])
		if err != nil {
			return nil, err
		}
		out := make([]byte, 64)
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out, nil
	}
}

func TestKeyserverPopRoundTrip(t *testing.T) {
	k, pub := popTestKey(t)
	line, err := ksSignedPub(pub, rsSigner(k))
	if err != nil {
		t.Fatal(err)
	}
	if err := ksVerifySignedPub(line); err != nil {
		t.Fatalf("own line refused: %v", err)
	}
	// macOS returns DER: normalised to r||s and still verifies.
	der := func(d []byte) ([]byte, error) {
		h := sha256.Sum256(d)
		r, s, _ := ecdsa.Sign(rand.Reader, k, h[:])
		return asn1.Marshal(struct{ R, S *big.Int }{r, s})
	}
	if l2, err := ksSignedPub(pub, der); err != nil || ksVerifySignedPub(l2) != nil {
		t.Fatalf("DER signature not normalised: %v", err)
	}
}

func TestKeyserverPopRefusals(t *testing.T) {
	k, pub := popTestKey(t)
	line, _ := ksSignedPub(pub, rsSigner(k))
	// A different ML-KEM half grafted onto the same point: refused.
	_, other := popTestKey(t)
	swapped := append(append([]byte{}, other[:mlkem.EncapsulationKeySize768]...), pub[mlkem.EncapsulationKeySize768:]...)
	sig := strings.SplitN(line, ".", 2)[1]
	if ksVerifySignedPub(base64.StdEncoding.EncodeToString(swapped)+"."+sig) == nil {
		t.Fatal("swapped KEM half accepted")
	}
	// Signed by a key that is not the point's: refused at signing time.
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := ksSignedPub(pub, rsSigner(k2)); err == nil {
		t.Fatal("signature by another key accepted")
	}
	if ksVerifySignedPub(base64.StdEncoding.EncodeToString(pub)) == nil {
		t.Fatal("unsigned key accepted")
	}
	if _, err := ksSigRS([]byte{1, 2, 3}); err == nil {
		t.Fatal("garbage signature accepted")
	}
}

// Cross-language vector: tests/keyserver_pop_test.php in WaveNetworks/p3sig verifies
// testdata/keyserver_pop_vector.txt with openssl; it must verify here too.
func TestKeyserverPopVector(t *testing.T) {
	b, err := os.ReadFile("testdata/keyserver_pop_vector.txt")
	if err != nil {
		t.Fatal(err)
	}
	if err := ksVerifySignedPub(string(b)); err != nil {
		t.Fatalf("vector: %v", err)
	}
}

func TestMachinePop(t *testing.T) {
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	pub, proof := machinePop(sk, "m-1", 1800000000)
	parts := strings.SplitN(proof, ".", 2)
	if parts[0] != "1800000000" {
		t.Fatalf("ts %q", parts[0])
	}
	sig, _ := base64.StdEncoding.DecodeString(parts[1])
	pk, _ := base64.StdEncoding.DecodeString(pub)
	if !ed25519.Verify(pk, []byte("p3sig-add-machine-key|m-1|"+pub+"|1800000000"), sig) {
		t.Fatal("machine proof does not verify over the add-machine-key text")
	}
	if ed25519.Verify(pk, []byte("p3sig-add-machine-key|m-2|"+pub+"|1800000000"), sig) {
		t.Fatal("proof verifies for another machine")
	}
}
