package main

// Post-quantum primitives (task #2925). Spec: WaveNetworks/p3sig docs/post-quantum.md.
// Frozen vectors: WaveNetworks/p3sig docs/pq-vectors/ (pq_vectors_test.go checks them).
//
//	seed (32, unchanged)
//	 ├─ Ed25519 key           = seed
//	 ├─ X-Wing key seed (32)  = BLAKE2b-256(key=seed, "p3sig/xwing/v1")
//	 └─ ML-DSA-65 seed ξ (32) = BLAKE2b-256(key=seed, "p3sig/mldsa65/v1")
//
// Seal v2 (§4.1):
//
//	[0]=0x02 [1]=kem (0x01 X-Wing | 0x02 MLKEM768-P256-hybrid) [2:2+c]=KEM ct
//	[..+24]=nonce [..]=XChaCha20-Poly1305 ct‖tag   AAD = every byte before the ct
//	key = BLAKE2b-256(key=ss, msg="p3sig/seal/v2"‖kem)
//
// X-Wing = draft-connolly-cfrg-xwing-kem = MLKEM768-X25519 of draft-ietf-hpke-pq
// (pk = pk_M(1184)‖pk_X(32), ct = ct_M(1088)‖ct_X(32), same bytes as Go crypto/hpke).
//
// MLKEM768-P256-hybrid (§4.3), p3sig's own combiner (BLAKE2b, the browser has no SHA3):
//
//	pk = ek_M(1184) ‖ P-256 SEC1 uncompressed(65)       ct = ct_M(1088) ‖ eph SEC1(65)
//	ss = BLAKE2b-256("p3sig/kem/mlkem768-p256/v1" ‖ ss_M ‖ ss_ecdh ‖ ct_ecdh ‖ pk_ecdh)
//
// Device wrap v2, scheme 0x03 hybrid-chip-mlkem (§4.2):
//
//	[0]=0x02 [1]=0x03 [2:67]=eph P-256 SEC1(65) [67:1155]=ct_M(1088)
//	[1155:1167]=nonce(12) [1167:]=AES-256-GCM ct‖tag     AAD=[0:1167]
//	key = BLAKE2b-256("p3sig/device-wrap/v2" ‖ ss_ecdh ‖ ss_M ‖ ct_ecdh ‖ ct_M)
//
// Hybrid signature (§4.4):
//
//	pk  = Ed25519 pk(32) ‖ ML-DSA-65 pk(1952)
//	sig = 0x02 ‖ Ed25519 sig(64) ‖ ML-DSA-65 sig(3309)
//	Ed25519 signs "p3sig-sig-v2"‖0x00‖M ; ML-DSA-65 signs M with context "p3sig-sig-v2"
//	valid only if BOTH verify.

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/rand"
	"crypto/sha3"
	"errors"

	"filippo.io/mldsa"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	pqLabelXWing   = "p3sig/xwing/v1"
	pqLabelMLDSA   = "p3sig/mldsa65/v1"
	pqLabelSeal    = "p3sig/seal/v2"
	pqLabelP256KEM = "p3sig/kem/mlkem768-p256/v1"
	pqLabelWrapV2  = "p3sig/device-wrap/v2"
	pqSigContext   = "p3sig-sig-v2"

	sealV2Version   byte = 0x02
	kemXWing        byte = 0x01
	kemMLKEMP256    byte = 0x02
	wrapV2Version   byte = 0x02
	schemeHybridMLK byte = 0x03
	hybridSigV2     byte = 0x02

	xwingPubLen  = mlkem.EncapsulationKeySize768 + 32 // 1216
	xwingCtLen   = mlkem.CiphertextSize768 + 32       // 1120
	p256PubLen   = 65
	p256HybPub   = mlkem.EncapsulationKeySize768 + p256PubLen // 1249
	p256HybCt    = mlkem.CiphertextSize768 + p256PubLen       // 1153
	mldsaPubLen  = 1952
	mldsaSigLen  = 3309
	hybridPubLen = ed25519.PublicKeySize + mldsaPubLen                 // 1984
	hybridSigLen = 1 + ed25519.SignatureSize + mldsaSigLen             // 3374
	wrapV2Header = 2 + p256PubLen + mlkem.CiphertextSize768 + nonceLen // 1167
)

var (
	ErrPQBadSeal = errors.New("pq: seal v2 malformed or does not open")
	ErrPQBadSig  = errors.New("pq: hybrid signature invalid")
)

func b2keyed(key []byte, parts ...[]byte) []byte {
	h, err := blake2b.New256(key)
	if err != nil {
		panic(err) // key ≤ 64 bytes by construction
	}
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// --- §3 derivation ------------------------------------------------------------

// DerivePQSeeds returns the X-Wing key seed and ML-DSA-65 ξ for an Ed25519 seed.
func DerivePQSeeds(seed []byte) (xwingSeed, mldsaSeed []byte) {
	return b2keyed(seed, []byte(pqLabelXWing)), b2keyed(seed, []byte(pqLabelMLDSA))
}

// --- X-Wing --------------------------------------------------------------------

type XWingKey struct {
	seed []byte
	dk   *mlkem.DecapsulationKey768
	x    *ecdh.PrivateKey
}

// NewXWingKey expands a 32-byte X-Wing seed: SHAKE256(seed) → d‖z (64) for ML-KEM,
// then 32 bytes for X25519 (draft-connolly-cfrg-xwing-kem, identical to crypto/hpke).
func NewXWingKey(seed []byte) (*XWingKey, error) {
	if len(seed) != 32 {
		return nil, errors.New("pq: X-Wing seed must be 32 bytes")
	}
	s := sha3.NewSHAKE256()
	s.Write(seed)
	e := make([]byte, 96)
	s.Read(e)
	dk, err := mlkem.NewDecapsulationKey768(e[:64])
	if err != nil {
		return nil, err
	}
	x, err := ecdh.X25519().NewPrivateKey(e[64:96])
	if err != nil {
		return nil, err
	}
	return &XWingKey{seed: append([]byte(nil), seed...), dk: dk, x: x}, nil
}

func (k *XWingKey) PublicKey() []byte {
	return append(k.dk.EncapsulationKey().Bytes(), k.x.PublicKey().Bytes()...)
}

func xwingCombine(ssM, ssX, ctX, pkX []byte) []byte {
	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssX)
	h.Write(ctX)
	h.Write(pkX)
	h.Write([]byte(`\.//^\`))
	return h.Sum(nil)
}

// xwingEncapsDerand: eseed = m(32, ML-KEM) ‖ ephemeral X25519 scalar(32).
func xwingEncapsDerand(pk, eseed []byte) (ss, ct []byte, err error) {
	if len(pk) != xwingPubLen || len(eseed) != 64 {
		return nil, nil, errors.New("pq: X-Wing bad public key or eseed")
	}
	ek, err := mlkem.NewEncapsulationKey768(pk[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return nil, nil, err
	}
	pkX := pk[mlkem.EncapsulationKeySize768:]
	ssM, ctM, err := mlkemtest.Encapsulate768(ek, eseed[:32])
	if err != nil {
		return nil, nil, err
	}
	eph, err := ecdh.X25519().NewPrivateKey(eseed[32:])
	if err != nil {
		return nil, nil, err
	}
	peer, err := ecdh.X25519().NewPublicKey(pkX)
	if err != nil {
		return nil, nil, err
	}
	ssX, err := eph.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	ctX := eph.PublicKey().Bytes()
	return xwingCombine(ssM, ssX, ctX, pkX), append(ctM, ctX...), nil
}

func (k *XWingKey) Decapsulate(ct []byte) ([]byte, error) {
	if len(ct) != xwingCtLen {
		return nil, ErrPQBadSeal
	}
	ctM, ctX := ct[:mlkem.CiphertextSize768], ct[mlkem.CiphertextSize768:]
	ssM, err := k.dk.Decapsulate(ctM)
	if err != nil {
		return nil, ErrPQBadSeal
	}
	peer, err := ecdh.X25519().NewPublicKey(ctX)
	if err != nil {
		return nil, ErrPQBadSeal
	}
	ssX, err := k.x.ECDH(peer)
	if err != nil {
		return nil, ErrPQBadSeal
	}
	return xwingCombine(ssM, ssX, ctX, k.x.PublicKey().Bytes()), nil
}

// --- MLKEM768-P256-hybrid (§4.3) ----------------------------------------------

func p256Combine(ssM, ssE, ctE, pkE []byte) []byte {
	return b2keyed(nil, []byte(pqLabelP256KEM), ssM, ssE, ctE, pkE)
}

// p256HybEncapsDerand: eseed = m(32) ‖ P-256 ephemeral scalar(32).
func p256HybEncapsDerand(pk, eseed []byte) (ss, ct []byte, err error) {
	if len(pk) != p256HybPub || len(eseed) != 64 {
		return nil, nil, errors.New("pq: P-256 hybrid bad public key or eseed")
	}
	ek, err := mlkem.NewEncapsulationKey768(pk[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return nil, nil, err
	}
	pkE := pk[mlkem.EncapsulationKeySize768:]
	ssM, ctM, err := mlkemtest.Encapsulate768(ek, eseed[:32])
	if err != nil {
		return nil, nil, err
	}
	eph, err := ecdh.P256().NewPrivateKey(eseed[32:])
	if err != nil {
		return nil, nil, err
	}
	peer, err := ecdh.P256().NewPublicKey(pkE)
	if err != nil {
		return nil, nil, err
	}
	ssE, err := eph.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	ctE := eph.PublicKey().Bytes()
	return p256Combine(ssM, ssE, ctE, pkE), append(ctM, ctE...), nil
}

// P256HybridDecapsulate: dk is the locally chip-sealed ML-KEM key; agree runs the
// chip's ECDH against the ephemeral point and returns the raw x-coordinate.
func P256HybridDecapsulate(dk *mlkem.DecapsulationKey768, chipPub []byte, agree func(ephSEC1 []byte) ([]byte, error), ct []byte) ([]byte, error) {
	if len(ct) != p256HybCt || len(chipPub) != p256PubLen {
		return nil, ErrPQBadSeal
	}
	ctM, ctE := ct[:mlkem.CiphertextSize768], ct[mlkem.CiphertextSize768:]
	ssM, err := dk.Decapsulate(ctM)
	if err != nil {
		return nil, ErrPQBadSeal
	}
	ssE, err := agree(ctE)
	if err != nil {
		return nil, err
	}
	return p256Combine(ssM, ssE, ctE, chipPub), nil
}

// --- Seal v2 (§4.1) ------------------------------------------------------------

func sealV2Key(ss []byte, kem byte) []byte { return b2keyed(ss, []byte(pqLabelSeal), []byte{kem}) }

func sealV2Assemble(kem byte, ss, kemCt, nonce, plaintext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(sealV2Key(ss, kem))
	if err != nil {
		return nil, err
	}
	hdr := make([]byte, 0, 2+len(kemCt)+len(nonce)+len(plaintext)+aead.Overhead())
	hdr = append(hdr, sealV2Version, kem)
	hdr = append(hdr, kemCt...)
	hdr = append(hdr, nonce...)
	return aead.Seal(hdr, nonce, plaintext, hdr), nil
}

// sealV2With is the deterministic core (test hook: fixed eseed + nonce).
func sealV2With(kem byte, recipientPub, eseed, nonce, plaintext []byte) ([]byte, error) {
	var ss, ct []byte
	var err error
	switch kem {
	case kemXWing:
		ss, ct, err = xwingEncapsDerand(recipientPub, eseed)
	case kemMLKEMP256:
		ss, ct, err = p256HybEncapsDerand(recipientPub, eseed)
	default:
		return nil, errors.New("pq: unknown kem")
	}
	if err != nil {
		return nil, err
	}
	return sealV2Assemble(kem, ss, ct, nonce, plaintext)
}

// SealV2 seals plaintext to an X-Wing (1216-byte) or P-256 hybrid (1249-byte) key.
func SealV2(recipientPub, plaintext []byte) ([]byte, error) {
	kem := kemXWing
	if len(recipientPub) == p256HybPub {
		kem = kemMLKEMP256
	}
	r := make([]byte, 64+chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(r); err != nil {
		return nil, err
	}
	return sealV2With(kem, recipientPub, r[:64], r[64:], plaintext)
}

// SealV2KEMCiphertext returns the kem byte and KEM ciphertext of a seal (what the
// dongle's UNSEAL v2 decapsulates).
func SealV2KEMCiphertext(blob []byte) (byte, []byte, error) {
	if len(blob) < 2 || blob[0] != sealV2Version {
		return 0, nil, ErrPQBadSeal
	}
	n := xwingCtLen
	if blob[1] == kemMLKEMP256 {
		n = p256HybCt
	} else if blob[1] != kemXWing {
		return 0, nil, ErrPQBadSeal
	}
	if len(blob) < 2+n+chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return 0, nil, ErrPQBadSeal
	}
	return blob[1], blob[2 : 2+n], nil
}

// OpenV2WithSecret finishes a seal once the KEM shared secret is known (from the
// host's own key or the dongle's UNSEAL v2).
func OpenV2WithSecret(blob, ss []byte) ([]byte, error) {
	kem, ct, err := SealV2KEMCiphertext(blob)
	if err != nil {
		return nil, err
	}
	off := 2 + len(ct)
	nonce := blob[off : off+chacha20poly1305.NonceSizeX]
	aead, err := chacha20poly1305.NewX(sealV2Key(ss, kem))
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, nonce, blob[off+len(nonce):], blob[:off+len(nonce)])
	if err != nil {
		return nil, ErrPQBadSeal
	}
	return pt, nil
}

// OpenV2 opens an X-Wing seal with the recipient's key.
func OpenV2(k *XWingKey, blob []byte) ([]byte, error) {
	kem, ct, err := SealV2KEMCiphertext(blob)
	if err != nil || kem != kemXWing {
		return nil, ErrPQBadSeal
	}
	ss, err := k.Decapsulate(ct)
	if err != nil {
		return nil, err
	}
	return OpenV2WithSecret(blob, ss)
}

// --- Device wrap v2, scheme 0x03 (§4.2) -----------------------------------------

func wrapV2Key(ssE, ssM, ctE, ctM []byte) []byte {
	return b2keyed(nil, []byte(pqLabelWrapV2), ssE, ssM, ctE, ctM)
}

// wrapHybridWith is the deterministic core: m = ML-KEM randomness, ephPriv = P-256 ephemeral.
func wrapHybridWith(secret []byte, chipPub *ecdh.PublicKey, ek *mlkem.EncapsulationKey768, ephPriv *ecdh.PrivateKey, m, nonce []byte) ([]byte, error) {
	ssE, err := ephPriv.ECDH(chipPub)
	if err != nil {
		return nil, err
	}
	ssM, ctM, err := mlkemtest.Encapsulate768(ek, m)
	if err != nil {
		return nil, err
	}
	ctE := ephPriv.PublicKey().Bytes()
	key := wrapV2Key(ssE, ssM, ctE, ctM)
	defer zero(key)
	hdr := make([]byte, 0, wrapV2Header)
	hdr = append(hdr, wrapV2Version, schemeHybridMLK)
	hdr = append(hdr, ctE...)
	hdr = append(hdr, ctM...)
	hdr = append(hdr, nonce...)
	ct, err := gcmSeal(key, nonce, secret, hdr)
	if err != nil {
		return nil, err
	}
	return append(hdr, ct...), nil
}

// WrapHybrid wraps secret to a device's chip P-256 key plus its local ML-KEM key.
func WrapHybrid(secret []byte, chipPub *ecdh.PublicKey, ek *mlkem.EncapsulationKey768) ([]byte, error) {
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	r := make([]byte, 32+nonceLen)
	if _, err := rand.Read(r); err != nil {
		return nil, err
	}
	return wrapHybridWith(secret, chipPub, ek, eph, r[:32], r[32:])
}

// UnwrapHybrid: agree runs the chip ECDH; dk is the chip-sealed local ML-KEM key.
func UnwrapHybrid(blob []byte, dk *mlkem.DecapsulationKey768, agree func(ephPubSEC1 []byte) ([]byte, error)) ([]byte, error) {
	if len(blob) < wrapV2Header+16 || blob[0] != wrapV2Version {
		return nil, ErrVersion
	}
	if blob[1] != schemeHybridMLK {
		return nil, ErrUnsupportedScheme
	}
	ctE := blob[2 : 2+p256PubLen]
	ctM := blob[2+p256PubLen : 2+p256PubLen+mlkem.CiphertextSize768]
	nonce := blob[wrapV2Header-nonceLen : wrapV2Header]
	ssE, err := agree(ctE)
	if err != nil {
		return nil, err
	}
	ssM, err := dk.Decapsulate(ctM)
	if err != nil {
		return nil, ErrUnwrap
	}
	key := wrapV2Key(ssE, ssM, ctE, ctM)
	defer zero(key)
	return gcmOpen(key, nonce, blob[wrapV2Header:], blob[:wrapV2Header])
}

// --- Hybrid signature (§4.4) ------------------------------------------------------

type HybridSigner struct {
	ed ed25519.PrivateKey
	pq *mldsa.PrivateKey
}

// NewHybridSigner derives the hybrid signer from the existing 32-byte seed.
func NewHybridSigner(seed []byte) (*HybridSigner, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("pq: seed must be 32 bytes")
	}
	_, xi := DerivePQSeeds(seed)
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), xi)
	if err != nil {
		return nil, err
	}
	return &HybridSigner{ed: ed25519.NewKeyFromSeed(seed), pq: pq}, nil
}

func (s *HybridSigner) PublicKey() []byte {
	return append(append([]byte(nil), s.ed.Public().(ed25519.PublicKey)...), s.pq.PublicKey().Bytes()...)
}

func edV2Message(m []byte) []byte {
	return append(append([]byte(pqSigContext), 0x00), m...)
}

func (s *HybridSigner) sign(m []byte, deterministic bool) ([]byte, error) {
	opts := &mldsa.Options{Context: pqSigContext}
	var pqSig []byte
	var err error
	if deterministic {
		pqSig, err = s.pq.SignDeterministic(m, opts)
	} else {
		pqSig, err = s.pq.Sign(nil, m, opts)
	}
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, hybridSigLen)
	out = append(out, hybridSigV2)
	out = append(out, ed25519.Sign(s.ed, edV2Message(m))...)
	return append(out, pqSig...), nil
}

// Sign makes a hedged (randomized) hybrid signature.
func (s *HybridSigner) Sign(m []byte) ([]byte, error) { return s.sign(m, false) }

// VerifyHybrid: valid only if both Ed25519 and ML-DSA-65 verify.
func VerifyHybrid(pub, m, sig []byte) error {
	if len(pub) != hybridPubLen || len(sig) != hybridSigLen || sig[0] != hybridSigV2 {
		return ErrPQBadSig
	}
	if !ed25519.Verify(ed25519.PublicKey(pub[:32]), edV2Message(m), sig[1:65]) {
		return ErrPQBadSig
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub[32:])
	if err != nil {
		return ErrPQBadSig
	}
	if err := mldsa.Verify(pk, m, sig[65:], &mldsa.Options{Context: pqSigContext}); err != nil {
		return ErrPQBadSig
	}
	return nil
}
