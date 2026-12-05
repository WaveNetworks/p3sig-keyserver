package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/nacl/box"
)

func swAgree(chip *ecdh.PrivateKey) func([]byte) ([]byte, error) {
	return func(peer []byte) ([]byte, error) {
		p, err := ecdh.P256().NewPublicKey(peer)
		if err != nil {
			return nil, err
		}
		return chip.ECDH(p)
	}
}

// The ML-KEM seed file is sealed to the chip: it reloads to the same key with the
// chip, is not the raw seed, and does not open with another chip.
func TestKSMLKEMChipSealed(t *testing.T) {
	chip, _ := ecdh.P256().GenerateKey(rand.Reader)
	path := filepath.Join(t.TempDir(), "keyserver-x.mlkem")
	if dk, err := ksLoadMLKEM(path, chip.PublicKey().Bytes(), swAgree(chip), false); dk != nil || err != nil {
		t.Fatalf("missing file without create: dk=%v err=%v", dk, err)
	}
	dk1, err := ksLoadMLKEM(path, chip.PublicKey().Bytes(), swAgree(chip), true)
	if err != nil || dk1 == nil {
		t.Fatal(err)
	}
	dk2, err := ksLoadMLKEM(path, chip.PublicKey().Bytes(), swAgree(chip), true)
	if err != nil || !bytes.Equal(dk1.EncapsulationKey().Bytes(), dk2.EncapsulationKey().Bytes()) {
		t.Fatalf("reload gave another key: %v", err)
	}
	if st, _ := os.Stat(path); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	raw, _ := os.ReadFile(path)
	blob, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if sc, err := SchemeOf(blob); err != nil || sc != schemeECDH || bytes.Contains(blob, dk1.Bytes()) {
		t.Fatal("seed file is not a chip wrap")
	}
	other, _ := ecdh.P256().GenerateKey(rand.Reader)
	if _, err := ksLoadMLKEM(path, other.PublicKey().Bytes(), swAgree(other), false); err == nil {
		t.Fatal("seed opened with another chip")
	}
}

func TestKSSplitPub(t *testing.T) {
	chip, _ := ecdh.P256().GenerateKey(rand.Reader)
	dk, _ := mlkem.GenerateKey768()
	hyb := ksHybridPub(dk, chip.PublicKey().Bytes())
	if len(hyb) != 1249 {
		t.Fatalf("hybrid pub %d bytes", len(hyb))
	}
	p, ek, err := ksSplitPub(hyb)
	if err != nil || ek == nil || !bytes.Equal(p, chip.PublicKey().Bytes()) {
		t.Fatal("hybrid split", err)
	}
	if _, ek, err := ksSplitPub(chip.PublicKey().Bytes()); err != nil || ek != nil {
		t.Fatal("classical split", err)
	}
	if _, _, err := ksSplitPub(hyb[:1000]); err == nil {
		t.Fatal("bad length accepted")
	}
	// The key server id is the P-256 point's, so going PQ does not change it.
	b1, _ := sealKSBundle([]byte(`{}`), [][]byte{hyb})
	b2, _ := sealKSBundle([]byte(`{}`), [][]byte{chip.PublicKey().Bytes()})
	for id := range b1.Wraps {
		if _, ok := b2.Wraps[id]; !ok {
			t.Fatal("server id changed with the hybrid key")
		}
	}
}

// End to end through /v1/unwrap: a bundle sealed to the hybrid key is a scheme 0x03
// wrap and opens; without the ML-KEM key, or with another one, it is refused; a
// classical wrap still opens (until §6).
func TestKeyserverHybridRoundTrip(t *testing.T) {
	f := newKSFixture(t)
	dk, _ := mlkem.GenerateKey768()
	hyb := ksHybridPub(dk, f.chip.PublicKey().Bytes())
	var err error
	f.bundle, err = sealKSBundle(f.values, [][]byte{hyb})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range f.bundle.Wraps {
		raw, _ := base64.StdEncoding.DecodeString(w)
		if raw[0] != wrapV2Version || raw[1] != schemeHybridMLK {
			t.Fatalf("wrap header %x, want 02 03", raw[:2])
		}
	}

	// No ML-KEM key loaded: refused (the reason is logged, the client sees 403).
	req, _ := f.request(t, f.now.Unix())
	if _, err := f.srv.unwrap(req, "203.0.113.7"); err == nil || !strings.Contains(err.Error(), "ML-KEM") {
		t.Fatalf("no ML-KEM key: %v", err)
	}
	req, _ = f.request(t, f.now.Unix()-1)
	if w := f.post(t, req, "203.0.113.7"); w.Code != http.StatusForbidden {
		t.Fatalf("no ML-KEM key over HTTP: %d %s", w.Code, w.Body)
	}
	// Another ML-KEM key: refused.
	other, _ := mlkem.GenerateKey768()
	f.srv.mlkem = other
	req, _ = f.request(t, f.now.Unix()+1)
	if w := f.post(t, req, "203.0.113.7"); w.Code != http.StatusForbidden {
		t.Fatalf("other ML-KEM key: %d %s", w.Code, w.Body)
	}
	// The right one: opens.
	f.srv.mlkem = dk
	req, replyPriv := f.request(t, f.now.Unix()+2)
	w := f.post(t, req, "203.0.113.7")
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	var resp map[string]string
	json.Unmarshal(w.Body.Bytes(), &resp)
	sealed, _ := base64.StdEncoding.DecodeString(resp["sealed"])
	var replyPub [32]byte
	rp, _ := base64.StdEncoding.DecodeString(req.Reply)
	copy(replyPub[:], rp)
	key, ok := box.OpenAnonymous(nil, sealed, &replyPub, replyPriv)
	if !ok {
		t.Fatal("reply does not open")
	}
	aead, _ := chacha20poly1305.NewX(key)
	nonce, _ := base64.StdEncoding.DecodeString(f.bundle.Nonce)
	ct, _ := base64.StdEncoding.DecodeString(f.bundle.CT)
	got, err := aead.Open(nil, nonce, ct, []byte(ksBundleAAD))
	if err != nil || !bytes.Equal(got, f.values) {
		t.Fatalf("values = %s err %v", got, err)
	}

	// Classical bundles still open on a PQ key server.
	f.bundle, _ = sealKSBundle(f.values, [][]byte{f.chip.PublicKey().Bytes()})
	req, _ = f.request(t, f.now.Unix()+3)
	if w := f.post(t, req, "203.0.113.7"); w.Code != http.StatusOK {
		t.Fatalf("classical on PQ server: %d %s", w.Code, w.Body)
	}
}
