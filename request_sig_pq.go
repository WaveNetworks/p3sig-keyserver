package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"net/url"
)

// setRequestSigs signs a request message twice (post-quantum §4.4 / §5.3):
//   - signature    = plain Ed25519 over M (what a key the server still holds as pq=0 checks);
//   - signature_pq = the hybrid 0x02 ‖ Ed25519 ‖ ML-DSA-65 over M (ctx p3sig-sig-v2), from the
//     same seed (no new backup material).
//
// Once the key's PQ halves are published (pq=1) the server REQUIRES a valid signature_pq and
// refuses Ed25519 alone, so every user (pubkey|ts) and machine (machine_id|ts) request carries
// both; the client never has to know which state the server is in.
func setRequestSigs(form url.Values, key ed25519.PrivateKey, m []byte) error {
	form.Set("signature", base64.StdEncoding.EncodeToString(ed25519.Sign(key, m)))
	hs, err := NewHybridSigner(key.Seed())
	if err != nil {
		return err
	}
	sig, err := hs.Sign(m)
	if err != nil {
		return err
	}
	form.Set("signature_pq", base64.StdEncoding.EncodeToString(sig))
	return nil
}
