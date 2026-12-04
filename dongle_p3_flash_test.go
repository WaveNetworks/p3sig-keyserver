package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"testing"
)

func ihexRec(typ byte, addr uint16, data []byte) string {
	rec := append([]byte{byte(len(data)), byte(addr >> 8), byte(addr), typ}, data...)
	var sum byte
	for _, b := range rec {
		sum += b
	}
	return fmt.Sprintf(":%X%02X\n", rec, byte(-int(sum)))
}

// task #2926: the flash image is MCUboot + primary slot only, so the MBR, the
// UF2 bootloader and the settings partition (pairing record) are never written.
func TestHexToUF2(t *testing.T) {
	img := ihexRec(4, 0, []byte{0, 0}) + ihexRec(0, 0x1000, []byte{1, 2, 3, 4}) +
		ihexRec(0, 0x1100, []byte{5}) + ihexRec(4, 0, []byte{0, 8}) + ihexRec(0, 0x4fff, []byte{9}) +
		ihexRec(1, 0, nil)
	u, err := hexToUF2([]byte(img))
	if err != nil {
		t.Fatal(err)
	}
	if len(u) != 3*512 {
		t.Fatalf("%d blocks, want 3", len(u)/512)
	}
	le := binary.LittleEndian
	for i, want := range []uint32{0x1000, 0x1100, 0x84f00} {
		b := u[512*i:]
		if le.Uint32(b) != 0x0A324655 || le.Uint32(b[508:]) != 0x0AB16F30 || le.Uint32(b[28:]) != uf2Family ||
			le.Uint32(b[12:]) != want || le.Uint32(b[20:]) != uint32(i) || le.Uint32(b[24:]) != 3 {
			t.Fatalf("block %d header", i)
		}
	}
	if u[32] != 1 || u[35] != 4 || u[36] != 0xff || u[512+32] != 5 || u[1024+32+0xff] != 9 {
		t.Fatal("block payload")
	}
	for name, bad := range map[string]string{
		"settings partition": ihexRec(4, 0, []byte{0, 0x0f}) + ihexRec(0, 0xe000, []byte{1}) + ihexRec(1, 0, nil),
		"MBR":                ihexRec(0, 0x0, []byte{1}) + ihexRec(1, 0, nil),
		"secondary slot":     ihexRec(4, 0, []byte{0, 8}) + ihexRec(0, 0x5000, []byte{1}) + ihexRec(1, 0, nil),
		"checksum":           strings.Replace(ihexRec(0, 0x1000, []byte{0xab}), "AB", "AC", 1) + ihexRec(1, 0, nil),
		"no EOF":             ihexRec(0, 0x1000, []byte{1}),
	} {
		if _, err := hexToUF2([]byte(bad)); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

// P3SIG_DONGLE_HEX=<NCS build>/merged.hex: the real image converts inside the guard.
func TestHexToUF2RealImage(t *testing.T) {
	p := os.Getenv("P3SIG_DONGLE_HEX")
	if p == "" {
		t.Skip("P3SIG_DONGLE_HEX not set")
	}
	src, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	u, err := hexToUF2(src)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d UF2 blocks, first 0x%x, last 0x%x", len(u)/512, binary.LittleEndian.Uint32(u[12:]), binary.LittleEndian.Uint32(u[len(u)-512+12:]))
}
