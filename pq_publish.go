package main

// Publishing a key's post-quantum halves and sealing to them (task #2925,
// docs/post-quantum.md §3 + §5.1). Server side: p3sig include/common/pqKeyFunctions.php.
//
// Every key derives its X-Wing seal key and ML-DSA-65 signing key from the SAME seed
// as its Ed25519 key, so publishing needs no new backup material. The proof is the
// §4.4 hybrid signature over
//
//	"p3sig/pq-keys/v1" ‖ 0x00 ‖ ed25519_pk ‖ kem_pk ‖ mldsa65_pk
//
// Once a row has kem_public_key (pq=1), every writer seals v2 to it.

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
)

const pqKeysLabel = "p3sig/pq-keys/v1"

func pqKeysMessage(ed, kem, mldsaPk []byte) []byte {
	m := make([]byte, 0, len(pqKeysLabel)+1+len(ed)+len(kem)+len(mldsaPk))
	m = append(m, pqKeysLabel...)
	m = append(m, 0)
	m = append(m, ed...)
	m = append(m, kem...)
	return append(m, mldsaPk...)
}

// pqKeysFor returns the base64 kem_public_key (X-Wing), sig_pq_public_key (ML-DSA-65)
// and proof for an Ed25519 vault key, as publishPqKeys takes them.
func pqKeysFor(edPriv ed25519.PrivateKey) (kemB64, sigPqB64, proofB64 string, err error) {
	xw, err := xwingFromEd(edPriv)
	if err != nil {
		return "", "", "", err
	}
	hs, err := NewHybridSigner(edPriv.Seed())
	if err != nil {
		return "", "", "", err
	}
	hpk := hs.PublicKey()
	ed, mldsaPk := hpk[:ed25519.PublicKeySize], hpk[ed25519.PublicKeySize:]
	kem := xw.PublicKey()
	proof, err := hs.Sign(pqKeysMessage(ed, kem, mldsaPk))
	if err != nil {
		return "", "", "", err
	}
	enc := base64.StdEncoding.EncodeToString
	return enc(kem), enc(mldsaPk), enc(proof), nil
}

// publishPqKeys attaches the key's PQ halves to its p3sig_keys row (pq=1). The
// server never replaces them; publishing the same values again is a no-op, so it is
// safe to call on every login / secret write.
func publishPqKeys(apiBase string, key ed25519.PrivateKey) (changed bool, err error) {
	kem, spk, proof, err := pqKeysFor(key)
	if err != nil {
		return false, err
	}
	extra := url.Values{}
	extra.Set("public_key", base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)))
	extra.Set("kem_public_key", kem)
	extra.Set("sig_pq_public_key", spk)
	extra.Set("proof", proof)
	var res struct {
		Changed bool `json:"changed"`
	}
	if err := userRequestKey(apiBase, "publishPqKeys", key, extra, &res); err != nil {
		return false, fmt.Errorf("publish post-quantum keys: %w", err)
	}
	return res.Changed, nil
}

// pqPublishForm is the publishPqKeys / publishMachinePqKeys request body for key.
func pqPublishForm(key ed25519.PrivateKey) (url.Values, error) {
	kem, spk, proof, err := pqKeysFor(key)
	if err != nil {
		return nil, err
	}
	extra := url.Values{}
	extra.Set("public_key", base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)))
	extra.Set("kem_public_key", kem)
	extra.Set("sig_pq_public_key", spk)
	extra.Set("proof", proof)
	return extra, nil
}

// publishMachinePqKeys attaches a MACHINE key's PQ halves to its p3sig_keys row: a
// machine-signed request (pullInto), same proof as the vault keys. Idempotent.
func publishMachinePqKeys(apiBase, machine string, key ed25519.PrivateKey) (changed bool, err error) {
	extra, err := pqPublishForm(key)
	if err != nil {
		return false, err
	}
	var res struct {
		Changed bool `json:"changed"`
	}
	if err := pullInto(apiBase, "publishMachinePqKeys", machine, key, extra, &res); err != nil {
		return false, fmt.Errorf("publish machine post-quantum keys: %w", err)
	}
	return res.Changed, nil
}

// sealForRecipientRaw writes seal v2 (X-Wing / MLKEM768-P256) to a recipient that
// has published its kem_public_key, and the classical sealed box otherwise. Both
// open with openSealedBoxRaw.
func sealForRecipientRaw(plaintext []byte, edPubB64, kemPubB64 string) (string, error) {
	if strings.TrimSpace(kemPubB64) != "" {
		return sealV2ForKemRaw(plaintext, kemPubB64)
	}
	return sealForKeyRaw(plaintext, edPubB64)
}
