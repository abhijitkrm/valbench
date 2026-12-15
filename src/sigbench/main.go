// sigbench: signing against verifying, on 1..N threads, single and batched.
//
// Every row: one operation run on -threads goroutines at once for -secs
// seconds. Columns: op, threads, total signatures per second, microseconds per
// signature on one thread.
//
//	ed25519_sign            one signature (the node's ed25519 library)
//	ed25519_verify          one verification, no batching
//	ed25519_verify_b64      batch verification, 64 per batch
//	ed25519_verify_b512     batch verification, 512 per batch (the node's shard size)
//	ed25519_bundle64_sign   one signature over 64 orders, per ORDER (SHA-256 of 64 x 72 B + 1 sign)
//	ed25519_bundle64_verify the same verified, per ORDER, 512 bundles per batch
//	std_ed25519_sign/verify Go's standard library, for reference
//	secp256k1_sign          one ECDSA signature (wallet orders, EIP-712)
//	secp256k1_recover       signer recovery, what verifying a wallet order costs
//	sha256_72B              one SHA-256 of a 72-byte order, for scale
//
// Post-quantum (the circl library, pure Go; none has batch verification):
//
//	mldsa44/65/87_sign, _verify       ML-DSA (FIPS 204, lattice), security levels 2 / 3 / 5
//	ed25519_mldsa44_*, ed448_mldsa65_* hybrids: a classical and a lattice signature together
//	slhdsa_sha2_128s/128f_*, slhdsa_shake_128f_*  SLH-DSA (FIPS 205, hash-based): s = small, f = fast
//	mldsa65_bundle64_sign, _verify    one ML-DSA-65 signature over 64 orders, per ORDER
//
// Stateful hash-based (LMS, RFC 8554, SHA-256; the trailofbits/lms-go library, pure Go):
//
//	lms_sha256_h10_w4_sign, _verify   tree of 2^10 one-time keys, Winternitz 4 (larger, faster)
//	lms_sha256_h10_w8_sign, _verify   the same, Winternitz 8 (smaller, slower)
//	lms_sha256_w4_keygen_leaf, _w8_   key setup, per one-time key (a tree of 2^h costs 2^h of these)
//
// A key signs 2^h messages and no more; the bench reuses one-time keys, which
// a real signer must never do. Sign and verify cost do not depend on h beyond
// 32 bytes and one hash per level.
//
// -sizes prints each scheme's public key and signature size and exits.
//
// Signing has no batched form: each signature is its own operation.
// secp256k1 here is the pure-Go implementation when built without cgo (the
// header line says which); the node itself uses the C library, which is faster.
package main

import (
	"crypto/ed25519"
	crand "crypto/rand"
	"crypto/sha256"
	"flag"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/eddilithium2"
	"github.com/cloudflare/circl/sign/eddilithium3"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	voi "github.com/oasisprotocol/curve25519-voi/primitives/ed25519"
	lmscommon "github.com/trailofbits/lms-go/lms/common"
	"github.com/trailofbits/lms-go/lms/lms"
)

const nKeys = 64 // distinct signers, as a 64-trader load

type fixture struct {
	pub  []voi.PublicKey
	priv []voi.PrivateKey
	msg  [][]byte // 32-byte digests
	sig  [][]byte
}

func mkFixture(n int) *fixture {
	f := &fixture{}
	for i := 0; i < nKeys; i++ {
		p, s, _ := voi.GenerateKey(crand.Reader)
		f.pub, f.priv = append(f.pub, p), append(f.priv, s)
	}
	for i := 0; i < n; i++ {
		m := make([]byte, 32)
		crand.Read(m)
		f.msg = append(f.msg, m)
		f.sig = append(f.sig, voi.Sign(f.priv[i%nKeys], m))
	}
	return f
}

// run calls fn(thread) on every thread until the time is up; fn returns the
// signatures it handled. It returns signatures per second (all threads) and
// microseconds per signature on one thread.
func run(threads int, d time.Duration, fn func(t int) int) (float64, float64) {
	var total atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	var stop atomic.Bool
	for t := 0; t < threads; t++ {
		wg.Add(1)
		go func(t int) {
			defer wg.Done()
			runtime.LockOSThread()
			<-start
			n := 0
			for !stop.Load() {
				n += fn(t)
			}
			total.Add(int64(n))
		}(t)
	}
	t0 := time.Now()
	close(start)
	time.Sleep(d)
	stop.Store(true)
	wg.Wait()
	el := time.Since(t0).Seconds()
	n := float64(total.Load())
	return n / el, el * float64(threads) / n * 1e6
}

// pq: the post-quantum schemes, by row name.
var pq = []struct {
	name string
	s    sign.Scheme
}{
	{"mldsa44", mldsa44.Scheme()},
	{"mldsa65", mldsa65.Scheme()},
	{"mldsa87", mldsa87.Scheme()},
	{"ed25519_mldsa44", eddilithium2.Scheme()},
	{"ed448_mldsa65", eddilithium3.Scheme()},
	{"slhdsa_sha2_128s", slhdsa.SHA2_128s.Scheme()},
	{"slhdsa_sha2_128f", slhdsa.SHA2_128f.Scheme()},
	{"slhdsa_shake_128f", slhdsa.SHAKE_128f.Scheme()},
}

// lmsSets: the LMS parameter sets benched, tree height 10.
var lmsSets = []struct {
	name string
	tc   lmscommon.LmsAlgorithmType
	h5   lmscommon.LmsAlgorithmType
	ots  lmscommon.LmsOtsAlgorithmType
}{
	{"w4", lmscommon.LMS_SHA256_M32_H10, lmscommon.LMS_SHA256_M32_H5, lmscommon.LMOTS_SHA256_N32_W4},
	{"w8", lmscommon.LMS_SHA256_M32_H10, lmscommon.LMS_SHA256_M32_H5, lmscommon.LMOTS_SHA256_N32_W8},
}

func sizes() {
	fmt.Printf("%-22s %12s %12s %22s\n", "scheme", "public key", "signature", "bytes/order, 1 per 64")
	row := func(n string, pk, sig int) { fmt.Printf("%-22s %12d %12d %22.1f\n", n, pk, sig, float64(sig)/64) }
	row("ed25519", 32, 64)
	row("secp256k1", 33, 65)
	for _, p := range pq {
		row(p.name, p.s.PublicKeySize(), p.s.SignatureSize())
	}
	for _, l := range lmsSets {
		sk, err := lms.NewPrivateKey(l.tc, l.ots)
		if err != nil {
			panic(err)
		}
		sig, err := sk.Sign(make([]byte, 32), nil)
		if err != nil {
			panic(err)
		}
		sb, _ := sig.ToBytes()
		pk := sk.Public()
		row("lms_sha256_h10_"+l.name, len(pk.ToBytes()), len(sb))
	}
}

func main() {
	threads := flag.Int("threads", 1, "threads running each operation at once")
	secs := flag.Float64("secs", 2, "seconds per operation")
	only := flag.String("only", "", "run only operations whose name contains this")
	label := flag.String("label", "", "layout label copied to every row")
	sz := flag.Bool("sizes", false, "print key and signature sizes and exit")
	flag.Parse()
	if *sz {
		sizes()
		return
	}
	runtime.GOMAXPROCS(*threads + 1)
	d := time.Duration(*secs * float64(time.Second))
	T := *threads
	f := mkFixture(4096)
	out := func(op string, fn func(t int) int) {
		if *only != "" && !strings.Contains(op, *only) {
			return
		}
		fn(0) // warm up
		ps, us := run(T, d, fn)
		fmt.Printf("%s\t%s\t%d\t%.0f\t%.2f\n", *label, op, T, ps, us)
	}
	fmt.Printf("# sigbench threads=%d secs=%.1f secp256k1=%s go=%s\n", T, *secs, secpImpl, runtime.Version())

	idx := make([]int, T) // per-thread cursor (own cache line not needed: read-mostly)
	next := func(t int) int { idx[t] = (idx[t] + 1) % len(f.msg); return idx[t] }

	out("ed25519_sign", func(t int) int {
		i := next(t)
		voi.Sign(f.priv[i%nKeys], f.msg[i])
		return 1
	})
	out("ed25519_verify", func(t int) int {
		i := next(t)
		if !voi.Verify(f.pub[i%nKeys], f.msg[i], f.sig[i]) {
			panic("verify failed")
		}
		return 1
	})
	for _, b := range []int{64, 512} {
		bvs := make([]*voi.BatchVerifier, T)
		for t := range bvs {
			bvs[t] = voi.NewBatchVerifierWithCapacity(b)
		}
		out(fmt.Sprintf("ed25519_verify_b%d", b), func(t int) int {
			bv := bvs[t].Reset()
			for k := 0; k < b; k++ {
				i := next(t)
				bv.Add(f.pub[i%nKeys], f.msg[i], f.sig[i])
			}
			if !bv.VerifyBatchOnly(crand.Reader) {
				panic("batch verify failed")
			}
			return b
		})
	}

	// One signature over 64 orders of 72 bytes: the per-ORDER cost.
	const per, osz = 64, 72
	bundle := make([]byte, per*osz)
	crand.Read(bundle)
	bd := sha256.Sum256(bundle)
	bsig := voi.Sign(f.priv[0], bd[:])
	out("ed25519_bundle64_sign", func(t int) int {
		h := sha256.Sum256(bundle)
		voi.Sign(f.priv[t%nKeys], h[:])
		return per
	})
	{
		const nb = 512
		bvs := make([]*voi.BatchVerifier, T)
		for t := range bvs {
			bvs[t] = voi.NewBatchVerifierWithCapacity(nb)
		}
		out("ed25519_bundle64_verify", func(t int) int {
			bv := bvs[t].Reset()
			for k := 0; k < nb; k++ {
				h := sha256.Sum256(bundle)
				bv.Add(f.pub[0], h[:], bsig)
			}
			if !bv.VerifyBatchOnly(crand.Reader) {
				panic("bundle verify failed")
			}
			return nb * per
		})
	}

	spub, spriv, _ := ed25519.GenerateKey(crand.Reader)
	ssig := ed25519.Sign(spriv, f.msg[0])
	out("std_ed25519_sign", func(t int) int { ed25519.Sign(spriv, f.msg[next(t)]); return 1 })
	out("std_ed25519_verify", func(t int) int {
		if !ed25519.Verify(spub, f.msg[0], ssig) {
			panic("std verify failed")
		}
		return 1
	})

	ek, _ := ethcrypto.GenerateKey()
	esig, _ := ethcrypto.Sign(f.msg[0], ek)
	out("secp256k1_sign", func(t int) int {
		if _, err := ethcrypto.Sign(f.msg[next(t)], ek); err != nil {
			panic(err)
		}
		return 1
	})
	out("secp256k1_recover", func(t int) int {
		if _, err := ethcrypto.Ecrecover(f.msg[0], esig); err != nil {
			panic(err)
		}
		return 1
	})

	for _, p := range pq {
		sc := p.s
		pk, sk, err := sc.GenerateKey()
		if err != nil {
			panic(err)
		}
		psig := sc.Sign(sk, f.msg[0], nil)
		out(p.name+"_sign", func(t int) int { sc.Sign(sk, f.msg[next(t)], nil); return 1 })
		out(p.name+"_verify", func(t int) int {
			if !sc.Verify(pk, f.msg[0], psig, nil) {
				panic(p.name + ": verify failed")
			}
			return 1
		})
	}
	{
		sc := mldsa65.Scheme()
		pk, sk, _ := sc.GenerateKey()
		bs := sc.Sign(sk, bd[:], nil)
		out("mldsa65_bundle64_sign", func(t int) int {
			h := sha256.Sum256(bundle)
			sc.Sign(sk, h[:], nil)
			return per
		})
		out("mldsa65_bundle64_verify", func(t int) int {
			h := sha256.Sum256(bundle)
			if !sc.Verify(pk, h[:], bs, nil) {
				panic("mldsa65 bundle verify failed")
			}
			return per
		})
	}

	for _, l := range lmsSets {
		l := l
		if *only != "" && !strings.Contains("lms_sha256_h10_"+l.name+"_sign_verify", *only) && !strings.Contains("lms_sha256_"+l.name+"_keygen_leaf", *only) {
			continue
		}
		t0 := time.Now()
		sk0, err := lms.NewPrivateKey(l.tc, l.ots)
		if err != nil {
			panic(err)
		}
		fmt.Printf("# lms_sha256_h10_%s key setup %.0f ms (1024 one-time keys, one thread)\n", l.name, time.Since(t0).Seconds()*1e3)
		pk := sk0.Public()
		const nv = 64 // verify cost depends on the message digits: average over 64 signatures
		vsigs := make([]lms.LmsSignature, nv)
		for i := range vsigs {
			if vsigs[i], err = sk0.Sign(f.msg[i], nil); err != nil {
				panic(err)
			}
		}
		fresh := sk0 // counter just past the verify fixtures; copies share the tree, which is read-only
		cur := make([]lms.LmsPrivateKey, T)
		left := make([]int, T)
		out("lms_sha256_h10_"+l.name+"_sign", func(t int) int {
			if left[t] == 0 { // start over before the 1,024 one-time keys run out
				cur[t], left[t] = fresh, 900
			}
			left[t]--
			if _, err := cur[t].Sign(f.msg[next(t)], nil); err != nil {
				panic(err)
			}
			return 1
		})
		out("lms_sha256_h10_"+l.name+"_verify", func(t int) int {
			i := next(t) % nv
			if !pk.Verify(f.msg[i], vsigs[i]) {
				panic("lms verify failed")
			}
			return 1
		})
		out("lms_sha256_"+l.name+"_keygen_leaf", func(t int) int {
			if _, err := lms.NewPrivateKey(l.h5, l.ots); err != nil {
				panic(err)
			}
			return 32
		})
	}

	order := bundle[:osz]
	out("sha256_72B", func(t int) int { sha256.Sum256(order); return 1 })
}
