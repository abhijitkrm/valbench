package lmsown

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"testing"

	lmscommon "github.com/trailofbits/lms-go/lms/common"
	"github.com/trailofbits/lms-go/lms/lms"
)

// TestBlock8 checks the active eight-lane compression and the portable one
// against crypto/sha256 on random 47- and 55-byte messages.
func TestBlock8(t *testing.T) {
	impls := map[string]func(*[16][8]uint32, *[8][8]uint32, *[64][8]uint32, *[8][8]uint32){
		"generic": block8Generic, "active(" + Lanes() + ")": block8,
	}
	for name, f := range impls {
		for _, n := range []int{24, 32} {
			for it := 0; it < 200; it++ {
				var msgs [8][64]byte
				var w [16][8]uint32
				for l := 0; l < 8; l++ {
					rand.Read(msgs[l][:23+n])
					msgs[l][23+n] = 0x80
					binary.BigEndian.PutUint64(msgs[l][56:], uint64(23+n)*8)
					for k := 0; k < 16; k++ {
						w[k][l] = binary.BigEndian.Uint32(msgs[l][4*k:])
					}
				}
				var out [8][8]uint32
				f(&w, &out, &kx8, &ivx8)
				for l := 0; l < 8; l++ {
					want := sha256.Sum256(msgs[l][:23+n])
					var got [32]byte
					for k := 0; k < 8; k++ {
						binary.BigEndian.PutUint32(got[4*k:], out[k][l])
					}
					if got != want {
						t.Fatalf("%s n=%d lane %d: got %x want %x", name, n, l, got, want)
					}
				}
			}
		}
	}
}

func TestKAT(t *testing.T) {
	// RFC 8554 test case 2: skip the HSS header (4) and the top-level part, as lms-go does.
	if !Verify(katRFC8554Pub, katRFC8554Msg, katRFC8554HSSSig[2568:]) {
		t.Fatal("RFC 8554 test case 2 (lower level) does not verify")
	}
	if !Verify(kat192Pub, kat192Msg, kat192Sig) {
		t.Fatal("SHA-256/192 known answer does not verify")
	}
	bad := append([]byte(nil), kat192Msg...)
	bad[0] ^= 1
	if Verify(kat192Pub, bad, kat192Sig) {
		t.Fatal("SHA-256/192 verifies a changed message")
	}
}

var tcs = map[[2]int]lmscommon.LmsAlgorithmType{
	{32, 5}: lmscommon.LMS_SHA256_M32_H5, {24, 5}: lmscommon.LMS_SHA256_M24_H5,
}
var otcs = map[[2]int]lmscommon.LmsOtsAlgorithmType{
	{32, 1}: lmscommon.LMOTS_SHA256_N32_W1, {32, 2}: lmscommon.LMOTS_SHA256_N32_W2,
	{32, 4}: lmscommon.LMOTS_SHA256_N32_W4, {32, 8}: lmscommon.LMOTS_SHA256_N32_W8,
	{24, 1}: lmscommon.LMOTS_SHA256_N24_W1, {24, 2}: lmscommon.LMOTS_SHA256_N24_W2,
	{24, 4}: lmscommon.LMOTS_SHA256_N24_W4, {24, 8}: lmscommon.LMOTS_SHA256_N24_W8,
}

// interop runs both directions against lms-go for every n and w at height 5.
func interop(t *testing.T) {
	msg := []byte("W0 interop: height 123, round 0, block id")
	for _, n := range []int{24, 32} {
		for _, w := range []int{1, 2, 4, 8} {
			t.Run(fmt.Sprintf("n%d_w%d", n, w), func(t *testing.T) {
				l, _ := LMSType(n, 5)
				o, _ := OTSType(n, w)
				var id lmscommon.ID
				rand.Read(id[:])
				seed := make([]byte, n)
				rand.Read(seed)
				ref, err := lms.NewPrivateKeyFromSeed(tcs[[2]int{n, 5}], otcs[[2]int{n, w}], id, seed)
				if err != nil {
					t.Fatal(err)
				}
				own := NewKeyFromSeed(l, o, [16]byte(id), seed, 2)
				refPub := ref.Public()
				if !bytes.Equal(refPub.ToBytes(), own.Public()) {
					t.Fatalf("public keys differ from the same seed:\n ref %x\n own %x", refPub.ToBytes(), own.Public())
				}
				for i := 0; i < 4; i++ {
					rs, err := ref.Sign(msg, rand.Reader)
					if err != nil {
						t.Fatal(err)
					}
					rb, _ := rs.ToBytes()
					if len(rb) != SigLen(l, o) {
						t.Fatalf("lms-go signature %d bytes, own length %d", len(rb), SigLen(l, o))
					}
					if !Verify(own.Public(), msg, rb) {
						t.Fatal("own Verify rejects an lms-go signature")
					}
					ob, err := own.Sign(msg)
					if err != nil {
						t.Fatal(err)
					}
					os, err := lms.LmsSignatureFromBytes(ob)
					if err != nil {
						t.Fatal(err)
					}
					if !refPub.Verify(msg, os) {
						t.Fatal("lms-go rejects an own signature")
					}
					for _, pos := range []int{0, 9, len(ob) / 2, len(ob) - 1} {
						bad := append([]byte(nil), ob...)
						bad[pos] ^= 0x40
						if Verify(own.Public(), msg, bad) {
							t.Fatalf("own Verify accepts a signature changed at byte %d", pos)
						}
					}
					if Verify(own.Public(), msg[1:], ob) {
						t.Fatal("own Verify accepts a different message")
					}
				}
			})
		}
	}
}

func TestInterop(t *testing.T) { interop(t) }

// TestInteropLanes forces the eight-lane scheduler with the portable compression,
// so the lane logic is tested on machines without AVX2 too.
func TestInteropLanes(t *testing.T) {
	b, u := block8, useX8
	defer func() { block8, useX8 = b, u }()
	block8, useX8 = block8Generic, true
	interop(t)
}

func TestExhaust(t *testing.T) {
	l, _ := LMSType(32, 5)
	o, _ := OTSType(32, 4)
	k, _ := GenerateKey(l, o, 1)
	for i := 0; i < 32; i++ {
		if _, err := k.Sign([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := k.Sign(nil); err == nil {
		t.Fatal("signed past the last one-time key")
	}
}

func TestVerifyAllocs(t *testing.T) {
	l, _ := LMSType(32, 5)
	o, _ := OTSType(32, 4)
	k, _ := GenerateKey(l, o, 1)
	msg := []byte("m")
	sig, _ := k.Sign(msg)
	pub := k.Public()
	Verify(pub, msg, sig)
	if a := testing.AllocsPerRun(100, func() { Verify(pub, msg, sig) }); a > 0 {
		t.Fatalf("Verify allocates %.1f times per call", a)
	}
}
