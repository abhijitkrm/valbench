package lmsown

import (
	"crypto/sha256"
	"encoding/binary"
)

// Every chain step and key derivation hashes I || q || u16(i) || u8(j) || tmp,
// 23 + n bytes (47 or 55): one SHA-256 block after padding. Eight independent
// chains therefore run in the eight 32-bit lanes of one AVX2 compression.

var sha256K = [64]uint32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

var sha256IV = [8]uint32{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19}

// block8 hashes eight independent one-block messages; useX8 says whether the
// eight-lane path is worth using (true only with the AVX2 assembly).
var (
	block8 = block8Generic
	useX8  bool
)

var kx8 [64][8]uint32
var ivx8 [8][8]uint32

func init() {
	for t := range kx8 {
		for l := 0; l < 8; l++ {
			kx8[t][l] = sha256K[t]
		}
	}
	for t := range ivx8 {
		for l := 0; l < 8; l++ {
			ivx8[t][l] = sha256IV[t]
		}
	}
}

// block8Generic is the portable eight-lane compression (reference for the assembly).
func block8Generic(w *[16][8]uint32, out *[8][8]uint32, k *[64][8]uint32, iv *[8][8]uint32) {
	for l := 0; l < 8; l++ {
		var m [64]uint32
		for t := 0; t < 16; t++ {
			m[t] = w[t][l]
		}
		for t := 16; t < 64; t++ {
			x, y := m[t-15], m[t-2]
			s0 := (x>>7 | x<<25) ^ (x>>18 | x<<14) ^ (x >> 3)
			s1 := (y>>17 | y<<15) ^ (y>>19 | y<<13) ^ (y >> 10)
			m[t] = s1 + m[t-7] + s0 + m[t-16]
		}
		a, b, c, d, e, f, g, h := iv[0][l], iv[1][l], iv[2][l], iv[3][l], iv[4][l], iv[5][l], iv[6][l], iv[7][l]
		for t := 0; t < 64; t++ {
			S1 := (e>>6 | e<<26) ^ (e>>11 | e<<21) ^ (e>>25 | e<<7)
			ch := (e & f) ^ (^e & g)
			t1 := h + S1 + ch + k[t][l] + m[t]
			S0 := (a>>2 | a<<30) ^ (a>>13 | a<<19) ^ (a>>22 | a<<10)
			maj := (a & b) | (c & (a | b))
			h, g, f, e, d, c, b, a = g, f, e, d+t1, c, b, a, t1+S0+maj
		}
		out[0][l], out[1][l], out[2][l], out[3][l] = a+iv[0][l], b+iv[1][l], c+iv[2][l], d+iv[3][l]
		out[4][l], out[5][l], out[6][l], out[7][l] = e+iv[4][l], f+iv[5][l], g+iv[6][l], h+iv[7][l]
	}
}

// engine is the per-goroutine lane state.
type engine struct {
	w    [16][8]uint32
	out  [8][8]uint32
	blk  [8][64]byte
	lane [8]struct{ i, j, end int }
}

// Lanes reports the hashing path in use.
func Lanes() string {
	if useX8 {
		return "avx2 x8"
	}
	return "scalar"
}

func (e *engine) setup(id *[16]byte, q uint32, n int) {
	for l := 0; l < 8; l++ {
		b := &e.blk[l]
		*b = [64]byte{}
		copy(b[:16], id[:])
		binary.BigEndian.PutUint32(b[16:], q)
		b[23+n] = 0x80
		binary.BigEndian.PutUint64(b[56:], uint64(23+n)*8)
	}
}

// run hashes the active lanes' blocks and writes each lane's n-byte result
// back into its block at offset 23 (the next step's input).
func (e *engine) run(n int, active *[8]bool) {
	for l := 0; l < 8; l++ {
		b := &e.blk[l]
		for k := 0; k < 16; k++ {
			e.w[k][l] = binary.BigEndian.Uint32(b[4*k:])
		}
	}
	block8(&e.w, &e.out, &kx8, &ivx8)
	for l := 0; l < 8; l++ {
		if !active[l] {
			continue
		}
		b := &e.blk[l]
		for k := 0; k < n/4; k++ {
			binary.BigEndian.PutUint32(b[23+4*k:], e.out[k][l])
		}
	}
}

func scalarStep(b []byte, n int) {
	s := sha256.Sum256(b[:23+n])
	copy(b[23:23+n], s[:n])
}

// chains advances chain i of y (n bytes each) through steps j = a[i] .. b[i]-1.
func (e *engine) chains(id *[16]byte, q uint32, n int, y []byte, a, b []byte) {
	p := len(a)
	if !useX8 {
		var blk [64]byte
		copy(blk[:16], id[:])
		binary.BigEndian.PutUint32(blk[16:], q)
		for i := 0; i < p; i++ {
			binary.BigEndian.PutUint16(blk[20:], uint16(i))
			copy(blk[23:], y[i*n:(i+1)*n])
			for j := int(a[i]); j < int(b[i]); j++ {
				blk[22] = byte(j)
				scalarStep(blk[:], n)
			}
			copy(y[i*n:], blk[23:23+n])
		}
		return
	}
	e.setup(id, q, n)
	var act [8]bool
	nact := 0
	nxt := 0
	fill := func(l int) bool {
		for nxt < p {
			i := nxt
			nxt++
			if a[i] < b[i] {
				ln := &e.lane[l]
				ln.i, ln.j, ln.end = i, int(a[i]), int(b[i])
				bl := &e.blk[l]
				binary.BigEndian.PutUint16(bl[20:], uint16(i))
				copy(bl[23:23+n], y[i*n:(i+1)*n])
				return true
			}
		}
		return false
	}
	for l := 0; l < 8; l++ {
		if fill(l) {
			act[l] = true
			nact++
		}
	}
	for nact > 0 {
		if nact <= 2 && nxt >= p {
			// one or two chains left: plain SHA-256 is cheaper than a full eight-lane block
			for l := 0; l < 8; l++ {
				if !act[l] {
					continue
				}
				ln := &e.lane[l]
				bl := &e.blk[l]
				for ; ln.j < ln.end; ln.j++ {
					bl[22] = byte(ln.j)
					scalarStep(bl[:], n)
				}
				copy(y[ln.i*n:], bl[23:23+n])
			}
			return
		}
		for l := 0; l < 8; l++ {
			if act[l] {
				e.blk[l][22] = byte(e.lane[l].j)
			}
		}
		e.run(n, &act)
		for l := 0; l < 8; l++ {
			if !act[l] {
				continue
			}
			ln := &e.lane[l]
			ln.j++
			if ln.j == ln.end {
				copy(y[ln.i*n:], e.blk[l][23:23+n])
				if !fill(l) {
					act[l] = false
					nact--
				}
			}
		}
	}
}

// derive writes the p private chain starts x[i] = H(I || q || u16(i) || 0xff || SEED)
// (RFC 8554 Appendix A) into out.
func (e *engine) derive(id *[16]byte, q uint32, n, p int, seed []byte, out []byte) {
	if !useX8 {
		var blk [64]byte
		copy(blk[:16], id[:])
		binary.BigEndian.PutUint32(blk[16:], q)
		blk[22] = 0xff
		for i := 0; i < p; i++ {
			binary.BigEndian.PutUint16(blk[20:], uint16(i))
			copy(blk[23:], seed[:n])
			s := sha256.Sum256(blk[:23+n])
			copy(out[i*n:], s[:n])
		}
		return
	}
	e.setup(id, q, n)
	var act [8]bool
	for i0 := 0; i0 < p; i0 += 8 {
		for l := 0; l < 8; l++ {
			i := i0 + l
			act[l] = i < p
			bl := &e.blk[l]
			binary.BigEndian.PutUint16(bl[20:], uint16(i))
			bl[22] = 0xff
			copy(bl[23:23+n], seed[:n])
		}
		e.run(n, &act)
		for l := 0; l < 8 && i0+l < p; l++ {
			copy(out[(i0+l)*n:], e.blk[l][23:23+n])
		}
	}
}
