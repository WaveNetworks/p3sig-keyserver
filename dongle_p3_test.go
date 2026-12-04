package main

// Runs the CLI's dongle client against the firmware's own proto.c (task #2628):
//   make -C ../p3sig/firmware/dongle/tests/host dongle_sim
//   P3SIG_DONGLE_SIM=../p3sig/firmware/dongle/tests/host/dongle_sim go test -run DongleP3

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"os/exec"
	"testing"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/ssh"
)

type simDongle struct {
	in  io.WriteCloser
	out io.Reader
	cmd *exec.Cmd
}

func startSim(t *testing.T) *simDongle {
	p := os.Getenv("P3SIG_DONGLE_SIM")
	if p == "" {
		t.Skip("P3SIG_DONGLE_SIM not set (build p3sig firmware/dongle/tests/host/dongle_sim)")
	}
	c := exec.Command(p)
	in, _ := c.StdinPipe()
	out, _ := c.StdoutPipe()
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); c.Wait() })
	return &simDongle{in, out, c}
}

func (d *simDongle) do(kind byte, msg []byte) (byte, []byte, error) {
	h := []byte{kind, byte(len(msg) >> 8), byte(len(msg))}
	if _, err := d.in.Write(append(h, msg...)); err != nil {
		return 0, nil, err
	}
	return d.record()
}

func (d *simDongle) record() (byte, []byte, error) {
	var r [3]byte
	if _, err := io.ReadFull(d.out, r[:]); err != nil {
		return 0, nil, err
	}
	b := make([]byte, int(r[1])<<8|int(r[2]))
	_, err := io.ReadFull(d.out, b)
	return r[0], b, err
}

// frag is one BLE write of one fragment, as the radio sees it ('b'): the
// notifies the dongle sends back (none until the message's last fragment).
func (d *simDongle) frag(f []byte) ([][]byte, error) {
	res, b, err := d.do('b', f)
	var out [][]byte
	for ; err == nil && res == 3; res, b, err = d.record() {
		out = append(out, b)
	}
	switch {
	case err != nil:
		return nil, err
	case res == 1:
		return nil, ErrDongleDropped
	}
	return out, nil
}

// simLink: 'U' USB frames, 'B' whole Noise messages, 'b' the same messages as
// BLE fragments through p3FragExchange (what the radio path does).
type simLink struct {
	d    *simDongle
	kind byte
}

func (l simLink) Exchange(m []byte) ([]byte, error) {
	if l.kind == 'b' {
		var q [][]byte
		return p3FragExchange(m, func(f []byte) error {
			n, err := l.d.frag(f)
			q = append(q, n...)
			return err
		}, func() ([]byte, error) {
			if len(q) == 0 {
				return nil, errors.New("sim: no reply fragment")
			}
			f := q[0]
			q = q[1:]
			return f, nil
		})
	}
	res, b, err := l.d.do(l.kind, m)
	if err == nil && res == 1 {
		err = ErrDongleDropped
	}
	return b, err
}

func rand32(t *testing.T) (k [32]byte) {
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	return
}

func TestDongleP3EndToEnd(t *testing.T) {
	d := startSim(t)
	usb, ble := simLink{d, 'U'}, simLink{d, 'B'}
	hostSK, unlock, seed := rand32(t), rand32(t), rand32(t)

	// Import the existing vault key: delegations made to it stay valid.
	p, err := DonglePair(usb, hostSK, unlock, &seed)
	if err != nil {
		t.Fatal(err)
	}
	want := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	if !bytes.Equal(p.VaultEd, want) {
		t.Fatal("imported vault key: public key differs")
	}
	if _, err := DonglePair(usb, hostSK, unlock, nil); err == nil {
		t.Fatal("second PAIR accepted while paired")
	}

	// The flash record holds neither the seed nor the unlock key.
	_, dump, _ := d.do('F', nil)
	if len(dump) == 0 || bytes.Contains(dump, seed[:]) || bytes.Contains(dump, unlock[:]) || bytes.Contains(dump, hostSK[:]) {
		t.Fatal("flash dump leaks a secret (or is empty)")
	}

	d.do('C', nil)
	s, err := OpenDongleSession(ble, hostSK, p.DongleStatic)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign([]byte("x")); err == nil {
		t.Fatal("signed while locked")
	}
	if err := s.Unlock(unlock); err != nil {
		t.Fatal(err)
	}
	ed, x, err := s.PubKeys()
	if err != nil || !bytes.Equal(ed, want) || x != p.VaultX {
		t.Fatalf("PUBKEYS: %v", err)
	}

	// A policy-sized message, sent in pieces, verifies like an ssh-ed25519 signature.
	policy := bytes.Repeat([]byte("p3sig policy line\n"), 200)
	sig, err := s.Sign(policy)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(want, policy, sig) {
		t.Fatal("dongle signature does not verify")
	}

	// Unseal gives the sender's per-item secret only.
	eph := rand32(t)
	ephPub, _ := curve25519.X25519(eph[:], curve25519.Basepoint)
	senderShared, _ := curve25519.X25519(eph[:], p.VaultX[:])
	var ep [32]byte
	copy(ep[:], ephPub)
	got, err := s.Unseal(ep)
	if err != nil || !bytes.Equal(got[:], senderShared) {
		t.Fatalf("UNSEAL: %v", err)
	}

	// Lock, then disconnect: the next session must unlock again.
	if err := s.Lock(); err != nil {
		t.Fatal(err)
	}
	d.do('D', nil)
	d.do('C', nil)
	s, err = OpenDongleSession(ble, hostSK, p.DongleStatic)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign([]byte("x")); err == nil {
		t.Fatal("signed after lock + reconnect without unlocking")
	}
	if err := s.Unlock(rand32(t)); err == nil {
		t.Fatal("wrong unlock key accepted")
	}

	// A host that was not paired cannot complete the handshake.
	d.do('D', nil)
	d.do('C', nil)
	if _, err := OpenDongleSession(ble, rand32(t), p.DongleStatic); err == nil {
		t.Fatal("unpaired host completed the handshake")
	}

	// A tampered message wipes the session and drops the link.
	d.do('D', nil)
	d.do('C', nil)
	s, err = OpenDongleSession(ble, hostSK, p.DongleStatic)
	if err != nil {
		t.Fatal(err)
	}
	m := s.noise.tx.seal(nil, []byte{p3OpLock})
	m[0] ^= 1
	if _, err := ble.Exchange(m); !errors.Is(err, ErrDongleDropped) {
		t.Fatalf("tampered message: want dropped link, got %v", err)
	}

	// UNPAIR needs a button press.
	if err := DongleUnpair(usb); err == nil {
		t.Fatal("UNPAIR without a press")
	}
	d.do('P', nil)
	if err := DongleUnpair(usb); err != nil {
		t.Fatal(err)
	}
}

// pair without --ble: the dongle reports its address over USB (INFO).
func TestDongleP3PairReadsBLE(t *testing.T) {
	d := startSim(t)
	dir := t.TempDir()
	t.Setenv("P3SIG_DONGLE_RECORD", dir+"/cfg/dongle-p3.json")
	paired, ble, err := DongleP3Info(simLink{d, 'U'})
	if err != nil || paired || ble != "F4:3C:F2:2D:2A:DC/random" {
		t.Fatalf("INFO before pairing: %v %q %v", paired, ble, err)
	}
	p, err := p3Pair(simLink{d, 'U'}, "", dir+"/phone/unlock.key", nil)
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := loadP3Record()
	if p.BLE != ble || rec.BLE != ble {
		t.Fatalf("record BLE %q", rec.BLE)
	}
	if paired, ble2, err := DongleP3Info(simLink{d, 'U'}); err != nil || !paired || ble2 != ble {
		t.Fatalf("INFO after pairing: %v %q %v", paired, ble2, err)
	}
}

// `--with dongle` on our firmware: pair over USB (record + unlock key saved
// apart), then loadDongleSigner signs over "BLE" and ssh verifies it.
func TestDongleP3WithDongle(t *testing.T) {
	d := startSim(t)
	dir := t.TempDir()
	t.Setenv("P3SIG_DONGLE_RECORD", dir+"/cfg/dongle-p3.json")
	t.Setenv("P3SIG_DONGLE_UNLOCK", "")
	p3OpenBLE = func(string) (DongleLink, io.Closer, error) {
		d.do('C', nil)
		return simLink{d, 'B'}, io.NopCloser(nil), nil
	}
	defer func() { p3OpenBLE = OpenDongleBLE }()

	if _, err := p3Pair(simLink{d, 'U'}, "AA:BB:CC:DD:EE:FF", dir+"/cfg/unlock.key", nil); err == nil {
		t.Fatal("unlock key next to the record accepted")
	}
	p, err := p3Pair(simLink{d, 'U'}, "AA:BB:CC:DD:EE:FF", dir+"/phone/unlock.key", nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := loadDongleSigner("")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s.PublicKey().(ssh.CryptoPublicKey).CryptoPublicKey().(ed25519.PublicKey), p.VaultEd) {
		t.Fatal("signer is not the vault key")
	}
	msg := bytes.Repeat([]byte("policy "), 300)
	sig, err := s.Sign(rand.Reader, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PublicKey().Verify(msg, sig); err != nil {
		t.Fatal(err)
	}
	// Without the phone's share the dongle stays locked.
	os.Remove(dir + "/phone/unlock.key")
	if _, err := loadDongleSigner(""); err == nil {
		t.Fatal("signed without the unlock key")
	}
}

// checkDongleV2 runs the post-quantum ops (task #2926) on an unlocked session:
// PUBKEYS2 parses, a seal v2 item to the dongle's X-Wing key opens through
// UNSEAL2, a SIGN2 over a multi-piece policy verifies, flips are refused.
// Returns the dongle's X-Wing and hybrid public keys.
func checkDongleV2(t *testing.T, s *DongleSession) (xw, hy []byte) {
	t.Helper()
	xw, hy, err := s.PubKeys2()
	if err != nil || len(xw) != xwingPubLen || len(hy) != hybridPubLen {
		t.Fatalf("PUBKEYS2: %v", err)
	}
	secret := []byte("db password, post-quantum")
	blob, err := SealV2(xw, secret)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.OpenSealV2(blob)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("UNSEAL2 + OpenV2WithSecret: %q %v", got, err)
	}
	blob[len(blob)-1] ^= 1
	if _, err := s.OpenSealV2(blob); err == nil {
		t.Fatal("tampered seal v2 opened")
	}
	if _, err := s.Unseal2(make([]byte, xwingCtLen-1)); err == nil {
		t.Fatal("short X-Wing ciphertext accepted")
	}
	policy := bytes.Repeat([]byte("p3sig policy v2 line\n"), 380) // ~8 KiB, 7 pieces
	sig, err := s.Sign2(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyHybrid(hy, policy, sig); err != nil {
		t.Fatalf("dongle SIGN2 does not verify: %v", err)
	}
	policy[0] ^= 1
	if VerifyHybrid(hy, policy, sig) == nil {
		t.Fatal("hybrid signature verified a different message")
	}
	if _, err := s.Sign2(make([]byte, p3SignMax+1)); err == nil {
		t.Fatal("over-size SIGN2 accepted")
	}
	return xw, hy
}

// The v2 ops over BLE fragments ('b', what the radio carries), on an imported
// vault seed: the dongle's PQ keys are the §3 derivation Go makes from the same
// seed, and the v2 refusals (locked, tamper, unpaired host) carry over.
func TestDongleP3V2Fragments(t *testing.T) {
	d := startSim(t)
	usb, ble := simLink{d, 'U'}, simLink{d, 'b'}
	hostSK, unlock, seed := rand32(t), rand32(t), rand32(t)
	p, err := DonglePair(usb, hostSK, unlock, &seed)
	if err != nil {
		t.Fatal(err)
	}
	xs, _ := DerivePQSeeds(seed[:])
	xk, _ := NewXWingKey(xs)
	hs, _ := NewHybridSigner(seed[:])

	d.do('C', nil)
	s, err := OpenDongleSession(ble, hostSK, p.DongleStatic)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.PubKeys2(); !p3IsStatus(err, 1) {
		t.Fatalf("PUBKEYS2 while locked: %v", err)
	}
	if _, err := s.Sign2([]byte("x")); !p3IsStatus(err, 1) {
		t.Fatalf("SIGN2 while locked: %v", err)
	}
	if err := s.Unlock(unlock); err != nil {
		t.Fatal(err)
	}
	xw, hy := checkDongleV2(t, s)
	if !bytes.Equal(xw, xk.PublicKey()) || !bytes.Equal(hy, hs.PublicKey()) {
		t.Fatal("dongle PQ keys differ from the Go §3 derivation of the same seed")
	}
	// A seal Go makes for the vault opens on the dongle; the dongle's secret = Go's.
	blob, _ := SealV2(xk.PublicKey(), []byte("v"))
	_, ct, _ := SealV2KEMCiphertext(blob)
	ss, err := s.Unseal2(ct)
	want, _ := xk.Decapsulate(ct)
	if err != nil || !bytes.Equal(ss, want) {
		t.Fatalf("UNSEAL2 != Go X-Wing decaps: %v", err)
	}

	// The flash record still holds no seed (nor the derived PQ seeds).
	_, dump, _ := d.do('F', nil)
	ms, _ := DerivePQSeeds(seed[:])
	if len(dump) == 0 || bytes.Contains(dump, seed[:]) || bytes.Contains(dump, ms) || bytes.Contains(dump, unlock[:]) {
		t.Fatal("flash dump leaks a secret (or is empty)")
	}

	// LOCK wipes the PQ keys with the vault.
	if err := s.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Unseal2(ct); !p3IsStatus(err, 1) {
		t.Fatalf("UNSEAL2 after LOCK: %v", err)
	}

	// Replay: a recorded request fragment-stream sent again is refused (nonce moved on).
	m := s.noise.tx.seal(nil, []byte{p3OpLock})
	if _, err := ble.Exchange(m); err != nil {
		t.Fatal(err)
	}
	if _, err := ble.Exchange(m); !errors.Is(err, ErrDongleDropped) {
		t.Fatalf("replayed message: want dropped link, got %v", err)
	}

	// A fragment out of order drops the link too.
	d.do('C', nil)
	if _, err := OpenDongleSession(ble, hostSK, p.DongleStatic); err != nil {
		t.Fatal(err)
	}
	if _, err := d.frag([]byte{1, 0}); !errors.Is(err, ErrDongleDropped) {
		t.Fatalf("out-of-order fragment: want dropped link, got %v", err)
	}

	// An unpaired host cannot finish the KKhfs handshake.
	d.do('C', nil)
	if _, err := OpenDongleSession(ble, rand32(t), p.DongleStatic); err == nil {
		t.Fatal("unpaired host completed the handshake")
	}
}

func TestP3Fragments(t *testing.T) {
	for _, n := range []int{1, p3FragData - 1, p3FragData, p3FragData + 1, 1232, 1152, p3MaxMsg} {
		msg := make([]byte, n)
		rand.Read(msg)
		fs := p3Fragments(msg)
		var r p3Reassembly
		for i, f := range fs {
			if len(f) > p3FragMTU {
				t.Fatalf("%d: fragment of %d bytes", n, len(f))
			}
			done, err := r.push(f)
			if err != nil || done != (i == len(fs)-1) {
				t.Fatalf("%d: fragment %d: %v %v", n, i, done, err)
			}
		}
		if !bytes.Equal(r.buf, msg) {
			t.Fatalf("%d: reassembled differs", n)
		}
	}
	var r p3Reassembly
	if _, err := r.push([]byte{0, 1, 2}); err == nil {
		t.Fatal("short middle fragment accepted")
	}
	r = p3Reassembly{}
	if _, err := r.push([]byte{1 | p3FragLast, 1}); err == nil {
		t.Fatal("out-of-order fragment accepted")
	}
}
