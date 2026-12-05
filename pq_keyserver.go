package main

// Key server, post-quantum (task #2925, docs/post-quantum.md §4.2 applied to the
// key server's chip, the way §4.3 does it for chip machines).
//
// The key server's identity is a chip P-256 agreement key, which no quantum-safe
// KEM can live in. So, as §4.2 says for devices, it adds a LOCAL ML-KEM-768 key
// whose seed never leaves this machine and is sealed by the chip:
//
//	~/.p3sig/keyserver-<label>.mlkem = base64 WrapECDH(seed(64), chip agreement pub)
//
// i.e. opening it needs the chip ECDH (TPM / Secure Enclave / CNG via Keystore.Agree),
// the same "sealed by the keystore" promise on linux, darwin and windows without any
// new platform code. The file alone is useless.
//
// `keyserver init` prints the HYBRID public key, ek_M(1184) ‖ P-256 SEC1(65) (1249 B,
// the §4.3 MLKEM768-P256 public-key layout). `keyserver seal --pub` given that key
// writes device wrap v2 (scheme 0x03 hybrid-chip-mlkem) instead of scheme 1; `serve`
// opens both (scheme 1 until the §6 drop). The key server id stays sha256 of the
// P-256 point, so it does not change when a server goes PQ.
//
// Still classical: the REPLY (bundle key sealed to the app's one-time X25519 reply
// key), because the PHP app client has no X-Wing yet.

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const ksHybridPubLen = mlkem.EncapsulationKeySize768 + p256PubLen // 1249

func ksMLKEMPath(label string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".p3sig", "keyserver-"+label+".mlkem"), nil
}

// ksLoadMLKEM opens the chip-sealed ML-KEM seed at path. create=true makes one (sealed
// to point, the chip's agreement key) when the file does not exist yet. A missing file
// with create=false returns (nil, nil): a classical-only key server.
func ksLoadMLKEM(path string, point []byte, agree func(peer []byte) ([]byte, error), create bool) (*mlkem.DecapsulationKey768, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if !create {
			return nil, nil
		}
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		pub, err := ecdh.P256().NewPublicKey(point)
		if err != nil {
			return nil, fmt.Errorf("chip point: %w", err)
		}
		seed := dk.Bytes()
		defer zero(seed)
		w, err := WrapECDH(seed, pub)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, []byte(base64.StdEncoding.EncodeToString(w)+"\n"), 0o600); err != nil {
			return nil, err
		}
		if err := os.Rename(tmp, path); err != nil {
			return nil, err
		}
		// Prove it opens with the chip before anything is sealed to it.
		return ksLoadMLKEM(path, point, agree, false)
	}
	if err != nil {
		return nil, err
	}
	w, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	seed, err := UnwrapECDH(w, agree)
	if err != nil {
		return nil, fmt.Errorf("%s does not open with this chip: %w", path, err)
	}
	defer zero(seed)
	return mlkem.NewDecapsulationKey768(seed)
}

// ksHybridPub is what `keyserver init` prints and `keyserver seal --pub` takes.
func ksHybridPub(dk *mlkem.DecapsulationKey768, point []byte) []byte {
	return append(append([]byte{}, dk.EncapsulationKey().Bytes()...), point...)
}

// ksSplitPub accepts a 65-byte P-256 point (classical, scheme 1) or a 1249-byte hybrid
// key (scheme 0x03) and returns the chip point plus the ML-KEM key (nil if classical).
func ksSplitPub(p []byte) ([]byte, *mlkem.EncapsulationKey768, error) {
	switch len(p) {
	case p256PubLen:
		return p, nil, nil
	case ksHybridPubLen:
		ek, err := mlkem.NewEncapsulationKey768(p[:mlkem.EncapsulationKeySize768])
		if err != nil {
			return nil, nil, fmt.Errorf("ML-KEM key: %w", err)
		}
		return p[mlkem.EncapsulationKeySize768:], ek, nil
	}
	return nil, nil, fmt.Errorf("key server public key is %d bytes; want %d (P-256) or %d (hybrid)", len(p), p256PubLen, ksHybridPubLen)
}

// ksWrapFor writes the bundle key wrap for one key server: hybrid (0x03) when it
// has an ML-KEM key, scheme 1 otherwise.
func ksWrapFor(key, point []byte, ek *mlkem.EncapsulationKey768) ([]byte, error) {
	pub, err := ecdh.P256().NewPublicKey(point)
	if err != nil {
		return nil, fmt.Errorf("key server point: %w", err)
	}
	if ek != nil {
		return WrapHybrid(key, pub, ek)
	}
	return WrapECDH(key, pub)
}

// ksUnwrapAny opens a scheme 1 or scheme 0x03 wrap. agree runs the chip ECDH.
func ksUnwrapAny(wrap []byte, dk *mlkem.DecapsulationKey768, agree func(eph []byte) ([]byte, error)) ([]byte, error) {
	if len(wrap) > 0 && wrap[0] == wrapV2Version {
		if dk == nil {
			return nil, errors.New("post-quantum wrap, but this key server has no ML-KEM key (run: p3sig keyserver init)")
		}
		return UnwrapHybrid(wrap, dk, agree)
	}
	return UnwrapECDH(wrap, agree)
}
