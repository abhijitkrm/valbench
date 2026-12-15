// Package lmsown is an RFC 8554 LMS implementation written for speed on validator
// hardware, for the W0 benchmark kit. It supports SHA-256 (n = m = 32) and
// SHA-256/192 (n = m = 24, NIST SP 800-208, type codes of RFC 9858), Winternitz
// 1, 2, 4, 8 and tree heights 5 to 25.
//
// Differences from github.com/trailofbits/lms-go, which it is checked against:
//   - no allocation on the verify path (pooled contexts, hashes on stack buffers);
//   - every Winternitz chain step and private-key derivation is one SHA-256 block,
//     so independent chains are hashed eight at a time with AVX2 when the CPU has
//     it (sha256x8_amd64.s); other CPUs use crypto/sha256 one block at a time;
//   - key generation builds leaves on several goroutines.
//
// The private key here keeps its counter in memory only. It is a benchmark and
// interoperability object, not the production signer (that is workstream W4).
package lmsown

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"runtime"
	"sync"
)

const (
	dPBLC = 0x8080
	dMESG = 0x8181
	dLEAF = 0x8282
	dINTR = 0x8383
)

// OTS holds LM-OTS parameters.
type OTS struct {
	Code uint32
	N    int // hash bytes
	W    int // Winternitz bits
	P    int // chains
	LS   int // checksum left shift
}

// LMS holds LMS tree parameters.
type LMS struct {
	Code uint32
	M    int
	H    int
}

func otsParams(n, w int) OTS {
	u := (8*n + w - 1) / w
	lg := 0
	for x := ((1 << w) - 1) * u; x > 1; x >>= 1 {
		lg++
	}
	v := (lg + 1 + w - 1) / w
	return OTS{N: n, W: w, P: u + v, LS: 16 - v*w}
}

// OTSType returns LM-OTS parameters for hash bytes n (24 or 32) and Winternitz w.
func OTSType(n, w int) (OTS, error) {
	wi := map[int]uint32{1: 0, 2: 1, 4: 2, 8: 3}
	k, ok := wi[w]
	if !ok || (n != 24 && n != 32) {
		return OTS{}, errors.New("lmsown: unsupported LM-OTS parameters")
	}
	o := otsParams(n, w)
	if n == 32 {
		o.Code = 1 + k
	} else {
		o.Code = 5 + k
	}
	return o, nil
}

// LMSType returns LMS parameters for hash bytes m (24 or 32) and tree height h.
func LMSType(m, h int) (LMS, error) {
	hi := map[int]uint32{5: 0, 10: 1, 15: 2, 20: 3, 25: 4}
	k, ok := hi[h]
	if !ok || (m != 24 && m != 32) {
		return LMS{}, errors.New("lmsown: unsupported LMS parameters")
	}
	l := LMS{M: m, H: h}
	if m == 32 {
		l.Code = 5 + k
	} else {
		l.Code = 10 + k
	}
	return l, nil
}

func otsByCode(c uint32) (OTS, bool) {
	switch {
	case c >= 1 && c <= 4:
		o, _ := OTSType(32, []int{1, 2, 4, 8}[c-1])
		return o, true
	case c >= 5 && c <= 8:
		o, _ := OTSType(24, []int{1, 2, 4, 8}[c-5])
		return o, true
	}
	return OTS{}, false
}

func lmsByCode(c uint32) (LMS, bool) {
	switch {
	case c >= 5 && c <= 9:
		l, _ := LMSType(32, []int{5, 10, 15, 20, 25}[c-5])
		return l, true
	case c >= 10 && c <= 14:
		l, _ := LMSType(24, []int{5, 10, 15, 20, 25}[c-10])
		return l, true
	}
	return LMS{}, false
}

// SigLen is the LMS signature length in bytes.
func SigLen(l LMS, o OTS) int { return 4 + (4 + o.N + o.P*o.N) + 4 + l.H*l.M }

// PubLen is the LMS public key length in bytes.
func PubLen(l LMS) int { return 4 + 4 + 16 + l.M }

func coef(s []byte, i, w int) int {
	return int(s[i*w/8]>>(8-(w*(i%(8/w))+w))) & ((1 << w) - 1)
}

// digits writes the p Winternitz digits of Q || Cksm(Q) into a.
func digits(o *OTS, q []byte, a []byte) {
	var v [34]byte
	copy(v[:], q[:o.N])
	sum := 0
	u := 8 * o.N / o.W
	mx := (1 << o.W) - 1
	for i := 0; i < u; i++ {
		sum += mx - coef(v[:], i, o.W)
	}
	sum <<= o.LS
	v[o.N] = byte(sum >> 8)
	v[o.N+1] = byte(sum)
	for i := 0; i < o.P; i++ {
		a[i] = byte(coef(v[:], i, o.W))
	}
}

// ctx is per-goroutine scratch: the 8-lane engine, a reusable SHA-256 and buffers.
type ctx struct {
	e   engine
	y   []byte // p * n chain values
	buf []byte // one-shot hash input, grown as needed and kept
	a   [265]byte
	b   [265]byte
}

var ctxPool = sync.Pool{New: func() any { return &ctx{y: make([]byte, 265*32), buf: make([]byte, 0, 22+265*32+256)} }}

func (c *ctx) grow(n int) []byte {
	if cap(c.buf) < n {
		c.buf = make([]byte, 0, n+n/2)
	}
	return c.buf[:n]
}

func u32(b []byte, v uint32) { binary.BigEndian.PutUint32(b, v) }

// leafPub hashes the p chain ends into the OTS public key K (n bytes into out).
func (c *ctx) leafPub(o *OTS, id *[16]byte, q uint32, ends []byte, out []byte) {
	b := c.grow(22 + o.P*o.N)
	copy(b[:16], id[:])
	u32(b[16:], q)
	binary.BigEndian.PutUint16(b[20:], dPBLC)
	copy(b[22:], ends[:o.P*o.N])
	s := sha256.Sum256(b)
	copy(out, s[:o.N])
}

// msgHash is Q = H(I || q || D_MESG || C || msg), n bytes.
func (c *ctx) msgHash(o *OTS, id *[16]byte, q uint32, cr []byte, msg []byte, out []byte) {
	b := c.grow(22 + o.N + len(msg))
	copy(b[:16], id[:])
	u32(b[16:], q)
	binary.BigEndian.PutUint16(b[20:], dMESG)
	copy(b[22:], cr[:o.N])
	copy(b[22+o.N:], msg)
	s := sha256.Sum256(b)
	copy(out, s[:o.N])
}

func leafHash(id *[16]byte, r uint32, k []byte, m int, out []byte) {
	var b [22 + 32]byte
	copy(b[:16], id[:])
	u32(b[16:], r)
	binary.BigEndian.PutUint16(b[20:], dLEAF)
	copy(b[22:], k[:m])
	s := sha256.Sum256(b[:22+m])
	copy(out, s[:m])
}

func intrHash(id *[16]byte, r uint32, left, right []byte, m int, out []byte) {
	var b [22 + 64]byte
	copy(b[:16], id[:])
	u32(b[16:], r)
	binary.BigEndian.PutUint16(b[20:], dINTR)
	copy(b[22:], left[:m])
	copy(b[22+m:], right[:m])
	s := sha256.Sum256(b[:22+2*m])
	copy(out, s[:m])
}

// Verify checks an LMS signature over msg against an encoded public key.
func Verify(pub, msg, sig []byte) bool {
	if len(pub) < 8 || len(sig) < 8 {
		return false
	}
	l, ok := lmsByCode(binary.BigEndian.Uint32(pub))
	if !ok {
		return false
	}
	o, ok := otsByCode(binary.BigEndian.Uint32(pub[4:]))
	if !ok || l.M != o.N || len(pub) != PubLen(l) || len(sig) != SigLen(l, o) {
		return false
	}
	var id [16]byte
	copy(id[:], pub[8:24])
	q := binary.BigEndian.Uint32(sig)
	if binary.BigEndian.Uint32(sig[4:]) != o.Code || q >= 1<<l.H {
		return false
	}
	off := 8 + o.N + o.P*o.N
	if binary.BigEndian.Uint32(sig[off:]) != l.Code {
		return false
	}
	c := ctxPool.Get().(*ctx)
	defer ctxPool.Put(c)
	n := o.N
	cr := sig[8 : 8+n]
	ys := sig[8+n : off]
	var qh [32]byte
	c.msgHash(&o, &id, q, cr, msg, qh[:])
	digits(&o, qh[:], c.a[:])
	mx := byte((1 << o.W) - 1)
	for i := 0; i < o.P; i++ {
		c.b[i] = mx
	}
	y := c.y[:o.P*n]
	copy(y, ys)
	c.e.chains(&id, q, n, y, c.a[:o.P], c.b[:o.P])
	var k, node [32]byte
	c.leafPub(&o, &id, q, y, k[:])
	r := uint32(1)<<l.H + q
	leafHash(&id, r, k[:], l.M, node[:])
	path := sig[off+4:]
	for i := 0; r > 1; i++ {
		p := path[i*l.M : (i+1)*l.M]
		if r&1 == 1 {
			intrHash(&id, r/2, p, node[:], l.M, node[:])
		} else {
			intrHash(&id, r/2, node[:], p, l.M, node[:])
		}
		r /= 2
	}
	return subtle.ConstantTimeCompare(node[:l.M], pub[24:24+l.M]) == 1
}

// PrivateKey is an LMS key with its whole tree in memory.
type PrivateKey struct {
	L    LMS
	O    OTS
	ID   [16]byte
	Seed [32]byte
	tree []byte // node r at (r-1)*m, r = 1 .. 2^(h+1)-1
	q    uint32
	mu   sync.Mutex
}

// leaf computes the OTS public key K of leaf q.
func (k *PrivateKey) otsPub(c *ctx, q uint32, out []byte) {
	o := &k.O
	y := c.y[:o.P*o.N]
	c.e.derive(&k.ID, q, o.N, o.P, k.Seed[:o.N], y)
	mx := byte((1 << o.W) - 1)
	for i := 0; i < o.P; i++ {
		c.a[i], c.b[i] = 0, mx
	}
	c.e.chains(&k.ID, q, o.N, y, c.a[:o.P], c.b[:o.P])
	c.leafPub(o, &k.ID, q, y, out)
}

// GenerateKey builds a key; threads <= 0 means all CPUs.
func GenerateKey(l LMS, o OTS, threads int) (*PrivateKey, error) {
	if l.M != o.N {
		return nil, errors.New("lmsown: LMS m and LM-OTS n differ")
	}
	k := &PrivateKey{L: l, O: o}
	rand.Read(k.ID[:])
	rand.Read(k.Seed[:])
	k.build(threads)
	return k, nil
}

// NewKeyFromSeed builds the key RFC 8554 Appendix A derives from seed and id.
func NewKeyFromSeed(l LMS, o OTS, id [16]byte, seed []byte, threads int) *PrivateKey {
	k := &PrivateKey{L: l, O: o, ID: id}
	copy(k.Seed[:], seed)
	k.build(threads)
	return k
}

func (k *PrivateKey) build(threads int) {
	if threads <= 0 {
		threads = runtime.GOMAXPROCS(0)
	}
	m, h := k.L.M, k.L.H
	nl := 1 << h
	k.tree = make([]byte, (2*nl)*m)
	node := func(r int) []byte { return k.tree[(r-1)*m : r*m] }
	var wg sync.WaitGroup
	var next sync.Mutex
	cur := 0
	for t := 0; t < threads; t++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := ctxPool.Get().(*ctx)
			defer ctxPool.Put(c)
			var kk [32]byte
			for {
				next.Lock()
				q := cur
				cur += 64
				next.Unlock()
				if q >= nl {
					return
				}
				for j := q; j < q+64 && j < nl; j++ {
					k.otsPub(c, uint32(j), kk[:])
					leafHash(&k.ID, uint32(nl+j), kk[:], m, node(nl+j))
				}
			}
		}()
	}
	wg.Wait()
	for r := nl - 1; r >= 1; r-- {
		intrHash(&k.ID, uint32(r), node(2*r), node(2*r+1), m, node(r))
	}
}

// Public returns the encoded public key.
func (k *PrivateKey) Public() []byte {
	b := make([]byte, PubLen(k.L))
	u32(b, k.L.Code)
	u32(b[4:], k.O.Code)
	copy(b[8:], k.ID[:])
	copy(b[24:], k.tree[:k.L.M])
	return b
}

// Remaining is the number of unused one-time keys.
func (k *PrivateKey) Remaining() int { return 1<<k.L.H - int(k.q) }

// SetIndex moves the counter (benchmarks only).
func (k *PrivateKey) SetIndex(q uint32) { k.q = q }

// Sign signs msg with the next one-time key.
func (k *PrivateKey) Sign(msg []byte) ([]byte, error) {
	k.mu.Lock()
	q := k.q
	if int(q) >= 1<<k.L.H {
		k.mu.Unlock()
		return nil, errors.New("lmsown: key exhausted")
	}
	k.q++
	k.mu.Unlock()
	o := &k.O
	n, m := o.N, k.L.M
	sig := make([]byte, SigLen(k.L, *o))
	u32(sig, q)
	u32(sig[4:], o.Code)
	cr := sig[8 : 8+n]
	rand.Read(cr)
	c := ctxPool.Get().(*ctx)
	defer ctxPool.Put(c)
	var qh [32]byte
	c.msgHash(o, &k.ID, q, cr, msg, qh[:])
	y := sig[8+n : 8+n+o.P*n]
	c.e.derive(&k.ID, q, n, o.P, k.Seed[:n], y)
	digits(o, qh[:], c.b[:])
	for i := 0; i < o.P; i++ {
		c.a[i] = 0
	}
	c.e.chains(&k.ID, q, n, y, c.a[:o.P], c.b[:o.P])
	off := 8 + n + o.P*n
	u32(sig[off:], k.L.Code)
	r := (1 << k.L.H) + int(q)
	for i := 0; i < k.L.H; i++ {
		s := r ^ 1
		copy(sig[off+4+i*m:], k.tree[(s-1)*m:s*m])
		r >>= 1
	}
	return sig, nil
}
