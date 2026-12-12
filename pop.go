package main

// Proof of possession for keys pasted into the p3sig web app (task #2986).
//
// Key server: `keyserver init` prints "<hybrid key b64>.<pop b64>", where pop is an
// ECDSA P-256 / SHA-256 signature (r‖s, 64 bytes) by the key server's chip key over
//
//	"p3sig-keyserver-pop-v1|" ‖ ML-KEM-768 ek (1184) ‖ P-256 point (65)
//
// so the ML-KEM half can't be swapped for one the server does not hold: saveKeyserver
// (hostedAppFunctions.php p3sig_keyserver_pop_ok) refuses a KEM half without it.
//
// Machine key: `p3sig machine key-proof --machine ID` (run ON the machine) signs
//
//	"p3sig-add-machine-key|<machine_id>|<public_key b64>|<ts>"
//
// with the machine's own Ed25519 key and prints "<ts>.<sig b64>"; addMachineKey
// (crypto.php p3sig_machine_pop_ok) checks it and stores it with the vault signature.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

const ksPopPrefix = "p3sig-keyserver-pop-v1|"

// ksPopMessage is the exact byte string the key server signs (and PHP verifies).
func ksPopMessage(hybridPub []byte) []byte {
	return append([]byte(ksPopPrefix), hybridPub...)
}

// ksSigRS normalises a keystore ECDSA signature to r‖s (64 bytes): Linux/Windows
// already return r‖s, macOS returns DER.
func ksSigRS(sig []byte) ([]byte, error) {
	if len(sig) == 64 {
		return sig, nil
	}
	var r, s big.Int
	in := cryptobyte.String(sig)
	var inner cryptobyte.String
	if !in.ReadASN1(&inner, asn1.SEQUENCE) || !in.Empty() ||
		!inner.ReadASN1Integer(&r) || !inner.ReadASN1Integer(&s) || !inner.Empty() ||
		r.Sign() <= 0 || s.Sign() <= 0 || r.BitLen() > 256 || s.BitLen() > 256 {
		return nil, fmt.Errorf("keystore returned an unrecognised ECDSA signature (%d bytes)", len(sig))
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out, nil
}

// ksSignedPub returns the keyserver.pub line: hybrid key, '.', proof of possession.
// sign is the chip's Sign (SHA-256 inside); the result is self-verified before use.
func ksSignedPub(hybridPub []byte, sign func(data []byte) ([]byte, error)) (string, error) {
	raw, err := sign(ksPopMessage(hybridPub))
	if err != nil {
		return "", fmt.Errorf("sign the key server key with the chip: %w", err)
	}
	rs, err := ksSigRS(raw)
	if err != nil {
		return "", err
	}
	line := base64.StdEncoding.EncodeToString(hybridPub) + "." + base64.StdEncoding.EncodeToString(rs)
	if err := ksVerifySignedPub(line); err != nil {
		return "", fmt.Errorf("the chip's signature does not verify against its own point: %w", err)
	}
	return line, nil
}

// ksVerifySignedPub checks a "<hybrid>.<pop>" line the way the web app does.
func ksVerifySignedPub(line string) error {
	parts := strings.Split(strings.Join(strings.Fields(line), ""), ".")
	if len(parts) != 2 {
		return fmt.Errorf("expected <key>.<proof>")
	}
	pub, err1 := base64.StdEncoding.DecodeString(parts[0])
	sig, err2 := base64.StdEncoding.DecodeString(parts[1])
	if err1 != nil || err2 != nil || len(pub) != ksHybridPubLen || len(sig) != 64 {
		return fmt.Errorf("malformed key or proof")
	}
	point, _, err := ksSplitPub(pub)
	if err != nil {
		return err
	}
	x, y := new(big.Int).SetBytes(point[1:33]), new(big.Int).SetBytes(point[33:65])
	pk := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
	d := sha256.Sum256(ksPopMessage(pub))
	if !ecdsa.Verify(pk, d[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return fmt.Errorf("proof of possession does not verify")
	}
	return nil
}

// machinePopMessage is the add-machine-key text (same as the vault signature's).
func machinePopMessage(machineID, pub string, ts int64) string {
	return "p3sig-add-machine-key|" + machineID + "|" + pub + "|" + strconv.FormatInt(ts, 10)
}

// machinePop signs the add-machine-key text with the machine key: "<ts>.<sig b64>".
func machinePop(key ed25519.PrivateKey, machineID string, ts int64) (pub, proof string) {
	pub = base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	sig := ed25519.Sign(key, []byte(machinePopMessage(machineID, pub, ts)))
	return pub, strconv.FormatInt(ts, 10) + "." + base64.StdEncoding.EncodeToString(sig)
}

// cmdMachineKeyProof: `p3sig machine key-proof --machine ID [--key PATH]`, run ON the
// machine whose key you are adding on the Machines page. Prints the public key and the
// proof to paste with it (valid for an hour).
func cmdMachineKeyProof(f map[string]string) error {
	_, machine, keyPath, _ := resolveRaw(f)
	if machine == "" || machine == "true" {
		return fmt.Errorf("usage: p3sig machine key-proof --machine MACHINE_ID [--key PATH] (the machine id from the Machines page)")
	}
	key, err := loadKey(keyPath)
	if err != nil {
		return err
	}
	pub, proof := machinePop(key, machine, time.Now().Unix())
	fmt.Fprintln(os.Stderr, "Paste on the Machines page (valid for one hour):")
	fmt.Printf("public key:  %s\nkey proof:   %s\n", pub, proof)
	return nil
}
