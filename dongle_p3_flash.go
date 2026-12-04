package main

// dongle_p3_flash.go — the owner-present steps for the post-quantum dongle
// firmware (task #2926, per #2831 every owner step is a p3sig subcommand):
//
//	p3sig dongle flash --image merged.hex [--bench]
//	p3sig dongle bench
//
// flash: converts the NCS build's merged.hex (MCUboot + signed app) to UF2,
// waits for the dongle's UF2BOOT drive (hold the button while plugging it in;
// the desktop mounts it), copies the image, waits for the dongle to come back
// as "p3sig dongle", then runs the `dongle status` checks (handshake, unlock,
// PQ keys, SIGN2 self-check). The image may only cover MCUboot and the primary
// slot (0x1000..0x85000), so the MBR, the UF2 bootloader and the settings
// partition holding the pairing record are never written: the pairing and the
// vault key survive the update.
//
// bench: over BLE runs the PQ ops on the board and reads the dongle's own op
// timings and work-queue stack high-water mark over USB (STATS 0x04), the
// numbers for the firmware README's post-quantum table.

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

const (
	p3OpStats = 0x04

	uf2Family    = 0xADA52840 // nRF52840
	uf2Payload   = 256
	p3ImageStart = 0x1000  // MCUboot (above the nRF5 MBR)
	p3ImageEnd   = 0x85000 // end of mcuboot_primary (partitions.yml); settings live at 0xfe000
)

// hexToUF2 parses Intel HEX and returns the UF2 image, refusing data outside
// [p3ImageStart, p3ImageEnd).
func hexToUF2(src []byte) ([]byte, error) {
	mem := map[uint32]byte{}
	var base uint32
	eof := false
	for ln, line := range strings.Split(string(src), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if eof || line[0] != ':' {
			return nil, fmt.Errorf("image line %d: not Intel HEX", ln+1)
		}
		rec, err := hex.DecodeString(line[1:])
		if err != nil || len(rec) < 5 || int(rec[0])+5 != len(rec) {
			return nil, fmt.Errorf("image line %d: malformed record", ln+1)
		}
		var sum byte
		for _, b := range rec {
			sum += b
		}
		if sum != 0 {
			return nil, fmt.Errorf("image line %d: checksum", ln+1)
		}
		data := rec[4 : len(rec)-1]
		off := uint32(binary.BigEndian.Uint16(rec[1:3]))
		switch rec[3] {
		case 0x00:
			for i, b := range data {
				a := base + off + uint32(i)
				if a < p3ImageStart || a >= p3ImageEnd {
					return nil, fmt.Errorf("image writes 0x%x, outside MCUboot + primary slot (0x%x..0x%x): refusing (it could hit the bootloader or the pairing record)", a, p3ImageStart, p3ImageEnd)
				}
				mem[a] = b
			}
		case 0x01:
			eof = true
		case 0x02:
			if len(data) != 2 {
				return nil, fmt.Errorf("image line %d: bad segment record", ln+1)
			}
			base = uint32(binary.BigEndian.Uint16(data)) << 4
		case 0x04:
			if len(data) != 2 {
				return nil, fmt.Errorf("image line %d: bad address record", ln+1)
			}
			base = uint32(binary.BigEndian.Uint16(data)) << 16
		case 0x03, 0x05: // start address: not used by UF2
		default:
			return nil, fmt.Errorf("image line %d: record type %d", ln+1, rec[3])
		}
	}
	if !eof || len(mem) == 0 {
		return nil, errors.New("image: no end-of-file record or no data")
	}
	pages := map[uint32]bool{}
	for a := range mem {
		pages[a&^(uf2Payload-1)] = true
	}
	addrs := make([]uint32, 0, len(pages))
	for a := range pages {
		addrs = append(addrs, a)
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i] < addrs[j] })
	out := make([]byte, 0, 512*len(addrs))
	for n, a := range addrs {
		blk := make([]byte, 512)
		le := binary.LittleEndian
		le.PutUint32(blk[0:], 0x0A324655)
		le.PutUint32(blk[4:], 0x9E5D5157)
		le.PutUint32(blk[8:], 0x00002000) // familyID present
		le.PutUint32(blk[12:], a)
		le.PutUint32(blk[16:], uf2Payload)
		le.PutUint32(blk[20:], uint32(n))
		le.PutUint32(blk[24:], uint32(len(addrs)))
		le.PutUint32(blk[28:], uf2Family)
		for i := range uint32(uf2Payload) {
			if b, ok := mem[a+i]; ok {
				blk[32+i] = b
			} else {
				blk[32+i] = 0xff
			}
		}
		le.PutUint32(blk[508:], 0x0AB16F30)
		out = append(out, blk...)
	}
	return out, nil
}

// uf2Volumes lists mounted UF2 bootloader drives (they hold INFO_UF2.TXT).
func uf2Volumes() []string {
	var roots []string
	switch runtime.GOOS {
	case "darwin":
		roots = []string{"/Volumes"}
	case "windows":
		var out []string
		for c := 'D'; c <= 'Z'; c++ {
			if _, err := os.Stat(string(c) + `:\INFO_UF2.TXT`); err == nil {
				out = append(out, string(c)+`:\`)
			}
		}
		return out
	default:
		u := os.Getenv("USER")
		roots = []string{"/media/" + u, "/run/media/" + u, "/media", "/mnt"}
	}
	var out []string
	for _, r := range roots {
		ents, _ := os.ReadDir(r)
		for _, e := range ents {
			d := filepath.Join(r, e.Name())
			if b, err := os.ReadFile(filepath.Join(d, "INFO_UF2.TXT")); err == nil && bytes.Contains(b, []byte("UF2")) {
				out = append(out, d)
			}
		}
	}
	return out
}

func p3DongleFlash(image string, wait time.Duration) error {
	src, err := os.ReadFile(image)
	if err != nil {
		return err
	}
	uf2, err := hexToUF2(src)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "image %s: %d UF2 blocks (0x%x..0x%x only; pairing record untouched)\n", filepath.Base(image), len(uf2)/512, p3ImageStart, p3ImageEnd)
	fmt.Fprintln(os.Stderr, "unplug the dongle, then hold its button while plugging it back in (LED green) …")
	var vol string
	for deadline := time.Now().Add(wait); ; time.Sleep(time.Second) {
		if v := uf2Volumes(); len(v) == 1 {
			vol = v[0]
			break
		} else if len(v) > 1 {
			return fmt.Errorf("more than one UF2 drive mounted (%s): leave only the dongle's", strings.Join(v, ", "))
		}
		if time.Now().After(deadline) {
			return errors.New("no UF2BOOT drive appeared (is it mounted? hold the button while plugging in)")
		}
	}
	info, _ := os.ReadFile(filepath.Join(vol, "INFO_UF2.TXT"))
	if !bytes.Contains(info, []byte("nRF52840")) {
		return fmt.Errorf("%s is not an nRF52840 UF2 bootloader:\n%s", vol, info)
	}
	fmt.Fprintf(os.Stderr, "UF2BOOT at %s, writing …\n", vol)
	f, err := os.Create(filepath.Join(vol, "P3SIG.UF2"))
	if err != nil {
		return err
	}
	_, err = f.Write(uf2)
	if serr := f.Sync(); err == nil {
		err = serr
	}
	// The bootloader resets as soon as the last block lands; a close error then is expected.
	f.Close()
	if err != nil && !strings.Contains(err.Error(), "input/output") {
		return err
	}
	fmt.Fprintln(os.Stderr, "written; waiting for the dongle to come back …")
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(time.Second) {
		if _, err := findDongleSerial(""); err == nil {
			break
		}
		if time.Now().After(deadline) {
			return errors.New("the dongle did not come back as \"p3sig dongle\" within 60 s (still in UF2BOOT? replug it without the button)")
		}
	}
	fmt.Println("flashed: the dongle is back")
	return nil
}

// p3Stats reads the dongle's STATS (0x04) over USB: the last op times (µs,
// oldest first) and the work-queue stack size and never-used bytes.
func p3Stats(usb DongleLink) (ops []uint32, stackUnused, stackSize uint32, err error) {
	r, err := usb.Exchange([]byte{p3OpStats})
	if err != nil {
		return nil, 0, 0, err
	}
	if len(r) < 10 || r[0] != 0 || len(r) != 10+4*int(r[1]) {
		if len(r) >= 1 && r[0] != 0 {
			return nil, 0, 0, fmt.Errorf("STATS refused (%v): firmware older than #2926?", p3Err(r[0]))
		}
		return nil, 0, 0, errors.New("dongle: malformed STATS reply")
	}
	k := int(r[1])
	for i := range k {
		ops = append(ops, binary.LittleEndian.Uint32(r[2+4*i:]))
	}
	return ops, binary.LittleEndian.Uint32(r[2+4*k:]), binary.LittleEndian.Uint32(r[6+4*k:]), nil
}

func p3Bench() error {
	usb, uc, err := p3OpenUSB("")
	if err != nil {
		return fmt.Errorf("bench reads the dongle's timings over USB: %w", err)
	}
	defer uc.Close()
	rec, err := loadP3Record()
	if err != nil {
		return fmt.Errorf("no pairing record: %w", err)
	}
	s, _, _, c, err := openP3Session(rec) // handshake, UNLOCK, PUBKEYS
	if err != nil {
		return err
	}
	defer c.Close()
	ops, _, _, err := p3Stats(usb)
	if err != nil {
		return err
	}
	last := func(n int) []uint32 {
		if len(ops) < n {
			return nil
		}
		return ops[len(ops)-n:]
	}
	row := func(name string, us uint32) { fmt.Printf("| %s | %.1f ms |\n", name, float64(us)/1000) }
	fmt.Println("| Op (on the nRF52840, work-queue time incl. Noise) | Time |")
	fmt.Println("|---|---|")
	if o := last(3); o != nil {
		row("KKhfs handshake reply (ML-KEM-768 encaps + 3 X25519)", o[0])
		row("UNLOCK: unseal seed + derive X-Wing + ML-DSA-65 keys", o[1])
	}
	xw, hy, err := s.PubKeys2()
	if err != nil {
		return err
	}
	blob, err := SealV2(xw, []byte("bench"))
	if err != nil {
		return err
	}
	if _, err := s.OpenSealV2(blob); err != nil {
		return err
	}
	if ops, _, _, err = p3Stats(usb); err != nil {
		return err
	}
	if o := last(1); o != nil {
		row("UNSEAL2: X-Wing decaps (1120-B ct, one message)", o[0])
	}
	for _, n := range []int{64, p3SignMax} {
		msg := bytes.Repeat([]byte{'p'}, n)
		sig, err := s.Sign2(msg)
		if err == nil {
			err = VerifyHybrid(hy, msg, sig)
		}
		if err != nil {
			return err
		}
		// SIGN2's LAST piece is the message before its 18 READs.
		var unused, size uint32
		if ops, unused, size, err = p3Stats(usb); err != nil {
			return err
		}
		reads := (hybridSigLen + p3ReadMax - 1) / p3ReadMax
		if o := last(reads + 1); o != nil {
			row(fmt.Sprintf("SIGN2: Ed25519 + ML-DSA-65 (hedged), %d-B message", n), o[0])
		}
		if n == p3SignMax {
			fmt.Printf("\nwork-queue stack: %d of %d bytes used at peak (never-touched %d)\n", size-unused, size, unused)
		}
	}
	return nil
}
