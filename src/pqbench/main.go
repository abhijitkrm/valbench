// pqbench: the W0 post-quantum measurements that sigbench does not cover.
//
// Parts (-part, comma-separated; default all):
//
//	lms    LMS (RFC 8554, SHA-256) at tree heights 10, 15, 20, Winternitz 4 and 8:
//	       key generation time, tree memory, sign and verify per signature, sizes.
//	       Height 20 with W8 is projected from the measured per-leaf cost unless -full.
//	hss    two-level HSS built from two LMS trees: verify with the upper level
//	       cached (one LMS verify) and uncached (two), and sizes for 20+20.
//	keygen parallel LMS key generation: one-time keys per second on 1..all threads,
//	       and the projected time to build a 2^20 tree that way.
//	votes  verifying one height's precommits for 4, 8, 20, 50, 100 validators:
//	       ed25519 (today), ed25519 + LMS (CometBFT now, decision D-7),
//	       ML-DSA-65 + LMS (CometBFT once it ships ML-DSA-65), FN-DSA-512 alone and
//	       with LMS (for comparison), ML-DSA-65 + own LMS SHA-256 and SHA-256/192;
//	       CPU per height on one
//	       thread, wall time per height on all threads, bytes per height.
//	lmsown our own RFC 8554 implementation (./lmsown: no allocation on verify, eight
//	       chains per AVX2 SHA-256 call) against lms-go, SHA-256 and SHA-256/192,
//	       W4 and W8: key generation, sign, verify, verifies per second on 1..all
//	       threads, height-20 key generation on all threads, sizes.
//	fndsa  FN-DSA (Falcon, draft FIPS 206) at 512 and 1024 with github.com/pornin/go-fn-dsa:
//	       key generation, sign and verify on one thread, verify on all threads, sizes.
//	lib    W0 run 3: the released library github.com/abhijitkrm/leanlms v0.2.0 with
//	       HSS 20+20 SHA-256 W4 (D-8): key generation, first start and cold restart,
//	       signing through the Signer with a FileStore (latency percentiles, the
//	       state write alone), HSS verify on 1..all threads, verify latency while a
//	       height-20 tree builds on all, half, a quarter and 4 threads, and votes
//	       with ML-DSA-65 + HSS. Writes one small state file (-dir).
//	kem    ML-KEM-768 key generation, encapsulation, decapsulation; X25519 for scale.
//	tls    TLS 1.3 full handshakes over loopback (127.0.0.1 only): X25519 against
//	       X25519MLKEM768, time per handshake and bytes each way.
//
// Output: tab-separated rows "part  name  value  unit  note"; lines starting with
// # are comments. Nothing here touches the network beyond 127.0.0.1, and nothing
// is written to disk except the lib part's state file in -dir.
package main

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mlkem"
	crand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/pornin/go-fn-dsa/fndsa"
	lmscommon "github.com/trailofbits/lms-go/lms/common"
	"github.com/trailofbits/lms-go/lms/lms"
	"pqbench/lmsown"
)

var (
	secs  = flag.Float64("secs", 3, "seconds per timed loop")
	parts = flag.String("part", "all", "parts to run: lms,hss,keygen,votes,lmsown,fndsa,kem,tls,lib or all")
	full  = flag.Bool("full", false, "also build the H20 W8 tree (about an hour on a validator core)")
	quick = flag.Bool("quick", false, "small sizes, for a dry run")
	label = flag.String("label", "", "label printed in the header")
)

func row(part, name string, v float64, unit, note string) {
	fmt.Printf("%s\t%s\t%.3f\t%s\t%s\n", part, name, v, unit, note)
}

func want(p string) bool {
	if *parts == "all" {
		return true
	}
	for _, x := range strings.Split(*parts, ",") {
		if x == p {
			return true
		}
	}
	return false
}

func dur() time.Duration { return time.Duration(*secs * float64(time.Second)) }

func randBytes(n int) []byte { b := make([]byte, n); crand.Read(b); return b }

// timeLoop runs fn until the time is up and returns microseconds per call.
func timeLoop(fn func()) float64 {
	d := dur()
	n := 0
	t0 := time.Now()
	for time.Since(t0) < d {
		fn()
		n++
	}
	return float64(time.Since(t0).Microseconds()) / float64(n)
}

type lmsSet struct {
	name string
	h    int
	tc   lmscommon.LmsAlgorithmType
	ots  lmscommon.LmsOtsAlgorithmType
	p    int // Winternitz chains for n = 32
}

var hTC = map[int]lmscommon.LmsAlgorithmType{5: lmscommon.LMS_SHA256_M32_H5, 10: lmscommon.LMS_SHA256_M32_H10,
	15: lmscommon.LMS_SHA256_M32_H15, 20: lmscommon.LMS_SHA256_M32_H20}
var wOTS = map[int]lmscommon.LmsOtsAlgorithmType{4: lmscommon.LMOTS_SHA256_N32_W4, 8: lmscommon.LMOTS_SHA256_N32_W8}
var wP = map[int]int{4: 67, 8: 34}

// lmsSigLen is RFC 8554's signature length for n = m = 32.
func lmsSigLen(h, w int) int { return 4 + (4 + 32 + wP[w]*32) + 4 + h*32 }

func mustKey(h, w int) lms.LmsPrivateKey {
	sk, err := lms.NewPrivateKey(hTC[h], wOTS[w])
	if err != nil {
		panic(err)
	}
	return sk
}

func partLMS() {
	fmt.Println("# lms: key generation is one thread (the library builds the whole tree); sign and verify one thread")
	heights := []int{10, 15, 20}
	if *quick {
		heights = []int{10}
	}
	leafCost := map[int]float64{} // seconds per one-time key, from the H10 build
	for _, w := range []int{4, 8} {
		for _, h := range heights {
			tag := fmt.Sprintf("h%d_w%d", h, w)
			if h == 20 && w == 8 && !*full {
				proj := leafCost[w] * float64(int(1)<<20)
				row("lms", tag+"_keygen", proj, "s", "projected from the H10 per-leaf cost (-full to measure)")
				row("lms", tag+"_tree_memory", float64(int64(1)<<21*32)/1e6, "MB", "2^(h+1) nodes x 32 B")
				row("lms", tag+"_sig_size", float64(lmsSigLen(h, w)), "B", "RFC 8554")
				continue
			}
			runtime.GC()
			t0 := time.Now()
			sk := mustKey(h, w)
			kg := time.Since(t0).Seconds()
			if h == 10 {
				leafCost[w] = kg / 1024
			}
			row("lms", tag+"_keygen", kg, "s", fmt.Sprintf("%d one-time keys, one thread", 1<<h))
			row("lms", tag+"_tree_memory", float64(int64(1)<<(h+1)*32)/1e6, "MB", "2^(h+1) nodes x 32 B")
			pk := sk.Public()
			msg := randBytes(160) // about a CometBFT vote's sign bytes
			n := 1000
			if w == 8 {
				n = 300
			}
			if n > 1<<h-1 {
				n = 1<<h - 1
			}
			sigs := make([]lms.LmsSignature, n)
			t1 := time.Now()
			for i := 0; i < n; i++ {
				s, err := sk.Sign(msg, nil)
				if err != nil {
					panic(err)
				}
				sigs[i] = s
			}
			row("lms", tag+"_sign", float64(time.Since(t1).Microseconds())/float64(n), "us", fmt.Sprintf("mean of %d signatures", n))
			i := 0
			v := timeLoop(func() {
				if !pk.Verify(msg, sigs[i%n]) {
					panic("lms verify failed")
				}
				i++
			})
			row("lms", tag+"_verify", v, "us", "")
			sb, _ := sigs[0].ToBytes()
			row("lms", tag+"_sig_size", float64(len(sb)), "B", "")
			row("lms", tag+"_pub_size", float64(len(pk.ToBytes())), "B", "")
		}
	}
}

func partHSS() {
	fmt.Println("# hss: two levels; the upper tree signs the lower tree's public key once per 2^h_lower signatures")
	for _, w := range []int{4, 8} {
		top, bot := mustKey(10, w), mustKey(10, w)
		tp, bp := top.Public(), bot.Public()
		bpb := bp.ToBytes()
		s1, err := top.Sign(bpb, nil)
		if err != nil {
			panic(err)
		}
		msg := randBytes(160)
		n := 200
		sigs := make([]lms.LmsSignature, n)
		for i := range sigs {
			sigs[i], _ = bot.Sign(msg, nil)
		}
		i := 0
		unc := timeLoop(func() {
			if !tp.Verify(bpb, s1) || !bp.Verify(msg, sigs[i%n]) {
				panic("hss verify failed")
			}
			i++
		})
		i = 0
		cached := timeLoop(func() {
			if !bp.Verify(msg, sigs[i%n]) {
				panic("hss verify failed")
			}
			i++
		})
		tag := fmt.Sprintf("hss2_w%d", w)
		row("hss", tag+"_verify_uncached", unc, "us", "upper + lower LMS verify")
		row("hss", tag+"_verify_cached", cached, "us", "lower only: the upper result is cached per lower tree")
		size := 4 + lmsSigLen(20, w) + len(bpb) + lmsSigLen(20, w)
		row("hss", tag+"_h20h20_sig_size", float64(size), "B", "4 + upper sig + lower pub + lower sig, 2^40 signatures")
		row("hss", tag+"_h20h10_sig_size", float64(4+lmsSigLen(20, w)+len(bpb)+lmsSigLen(10, w)), "B", "2^30 signatures")
	}
}

func partKeygen() {
	fmt.Println("# keygen: building one-time keys in parallel (a signer can build its next tree this way)")
	tmax := runtime.GOMAXPROCS(0)
	ths := []int{1, 2, 4, 8, 16, tmax}
	for _, w := range []int{4, 8} {
		seen := map[int]bool{}
		for _, t := range ths {
			if t > tmax || seen[t] {
				continue
			}
			seen[t] = true
			var total atomic.Int64
			var stop atomic.Bool
			var wg sync.WaitGroup
			t0 := time.Now()
			for j := 0; j < t; j++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for !stop.Load() {
						mustKey(5, w) // 32 one-time keys
						total.Add(32)
					}
				}()
			}
			time.Sleep(dur())
			stop.Store(true)
			wg.Wait()
			rate := float64(total.Load()) / time.Since(t0).Seconds()
			row("keygen", fmt.Sprintf("w%d_leaves_per_s_%dthreads", w, t), rate, "1/s", "")
			row("keygen", fmt.Sprintf("w%d_h20_tree_%dthreads", w, t), float64(int(1)<<20)/rate, "s", "projected")
		}
	}
}

type validator struct {
	edPub  ed25519.PublicKey
	edSig  []byte
	mlPub  *mldsa65.PublicKey
	mlSig  []byte
	lmsPub lms.LmsPublicKey
	lmsSig lms.LmsSignature
	fnPub  []byte
	fnSig  []byte
	owPub  []byte // own LMS SHA-256 W4
	owSig  []byte
	o2Pub  []byte // own LMS SHA-256/192 W4
	o2Sig  []byte
}

func ownKey(n, w, h, threads int) *lmsown.PrivateKey {
	l, err := lmsown.LMSType(n, h)
	if err != nil {
		panic(err)
	}
	o, err := lmsown.OTSType(n, w)
	if err != nil {
		panic(err)
	}
	k, err := lmsown.GenerateKey(l, o, threads)
	if err != nil {
		panic(err)
	}
	return k
}

var refTC = map[[2]int]lmscommon.LmsAlgorithmType{{32, 10}: lmscommon.LMS_SHA256_M32_H10, {24, 10}: lmscommon.LMS_SHA256_M24_H10}
var refOTS = map[[2]int]lmscommon.LmsOtsAlgorithmType{{32, 4}: lmscommon.LMOTS_SHA256_N32_W4, {32, 8}: lmscommon.LMOTS_SHA256_N32_W8,
	{24, 4}: lmscommon.LMOTS_SHA256_N24_W4, {24, 8}: lmscommon.LMOTS_SHA256_N24_W8}

// rate runs check on t goroutines for the timed loop and returns calls per second.
func rate(t int, check func()) float64 {
	var total atomic.Int64
	var stop atomic.Bool
	var wg sync.WaitGroup
	t0 := time.Now()
	for j := 0; j < t; j++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				check()
				total.Add(1)
			}
		}()
	}
	time.Sleep(dur())
	stop.Store(true)
	wg.Wait()
	return float64(total.Load()) / time.Since(t0).Seconds()
}

func partLMSOwn() {
	tmax := runtime.GOMAXPROCS(0)
	fmt.Printf("# lmsown: own RFC 8554 (hashing: %s) against lms-go; one thread unless marked; tree height 10\n", lmsown.Lanes())
	msg := randBytes(160)
	type set struct{ n, w int }
	sets := []set{{32, 4}, {24, 4}, {32, 8}, {24, 8}}
	verifiers := map[string]func(){}
	for _, st := range sets {
		name := fmt.Sprintf("n%d_w%d", st.n, st.w)
		l, _ := lmsown.LMSType(st.n, 10)
		o, _ := lmsown.OTSType(st.n, st.w)
		t0 := time.Now()
		k := ownKey(st.n, st.w, 10, 1)
		kg := time.Since(t0)
		row("lmsown", name+"_own_keygen_h10", kg.Seconds(), "s", "1024 one-time keys, one thread")
		row("lmsown", name+"_own_keygen_leaf", float64(kg.Microseconds())/1024, "us", "per one-time key, one thread")
		pub := k.Public()
		var sig []byte
		k.SetIndex(0)
		nsig := 0
		row("lmsown", name+"_own_sign", timeLoop(func() {
			if k.Remaining() == 0 {
				k.SetIndex(0) // benchmark only: reuse is never allowed for real keys
			}
			var err error
			if sig, err = k.Sign(msg); err != nil {
				panic(err)
			}
			nsig++
		}), "us", "")
		row("lmsown", name+"_own_verify", timeLoop(func() {
			if !lmsown.Verify(pub, msg, sig) {
				panic("own LMS verify failed: " + name)
			}
		}), "us", "")
		// lms-go, same parameters, same process
		rk, err := lms.NewPrivateKey(refTC[[2]int{st.n, 10}], refOTS[[2]int{st.n, st.w}])
		if err != nil {
			panic(err)
		}
		rs, err := rk.Sign(msg, nil)
		if err != nil {
			panic(err)
		}
		rp := rk.Public()
		rb, _ := rs.ToBytes()
		if !lmsown.Verify(rp.ToBytes(), msg, rb) {
			panic("own verify rejects lms-go signature: " + name)
		}
		row("lmsown", name+"_lmsgo_verify", timeLoop(func() {
			if !rp.Verify(msg, rs) {
				panic("lms-go verify failed: " + name)
			}
		}), "us", "")
		row("lmsown", name+"_sig_size", float64(lmsown.SigLen(l, o)), "B", "height 10; +"+fmt.Sprint(st.n)+" B per extra level of height")
		row("lmsown", name+"_pub_size", float64(lmsown.PubLen(l)), "B", "")
		if st.w == 4 {
			p, sg := pub, sig
			verifiers["own_"+name] = func() {
				if !lmsown.Verify(p, msg, sg) {
					panic("own verify failed")
				}
			}
			if st.n == 32 {
				verifiers["lmsgo_"+name] = func() {
					if !rp.Verify(msg, rs) {
						panic("lms-go verify failed")
					}
				}
			}
		}
	}
	// verifies per second as threads grow
	ths := []int{1, 2, 4, 8, 16, tmax / 2, tmax}
	for _, v := range []string{"lmsgo_n32_w4", "own_n32_w4", "own_n24_w4"} {
		seen := map[int]bool{}
		for _, t := range ths {
			if t < 1 || t > tmax || seen[t] {
				continue
			}
			seen[t] = true
			row("lmsown", fmt.Sprintf("%s_verify_per_s_%dthreads", v, t), rate(t, verifiers[v]), "1/s", "")
		}
	}
	// height-20 trees on all threads (height 15 with -quick)
	hb := 20
	if *quick {
		hb = 15
	}
	for _, n := range []int{32, 24} {
		t0 := time.Now()
		k := ownKey(n, 4, hb, tmax)
		row("lmsown", fmt.Sprintf("n%d_w4_own_keygen_h%d_%dthreads", n, hb, tmax), time.Since(t0).Seconds(), "s", fmt.Sprintf("%d one-time keys", 1<<hb))
		l, _ := lmsown.LMSType(n, 20)
		o, _ := lmsown.OTSType(n, 4)
		row("lmsown", fmt.Sprintf("n%d_w4_sig_size_h20", n), float64(lmsown.SigLen(l, o)), "B", "")
		row("lmsown", fmt.Sprintf("n%d_w4_hss_20_20_sig_size", n), float64(4+2*lmsown.SigLen(l, o)+lmsown.PubLen(l)), "B", "two levels")
		_ = k
	}
}

// FN-DSA: raw message (no pre-hash), empty context, as the library's own benchmarks.
func fnSign(sk, msg []byte) []byte {
	sig, err := fndsa.Sign(nil, sk, fndsa.DOMAIN_NONE, crypto.Hash(0), msg)
	if err != nil {
		panic(err)
	}
	return sig
}

func fnVerify(vk, msg, sig []byte) bool {
	return fndsa.Verify(vk, fndsa.DOMAIN_NONE, crypto.Hash(0), msg, sig)
}

func partFNDSA() {
	tmax := runtime.GOMAXPROCS(0)
	fmt.Printf("# fndsa: github.com/pornin/go-fn-dsa v0.3.0; keygen, sign, verify one thread; verify_all = %d threads\n", tmax)
	msg := randBytes(160)
	for _, logn := range []uint{9, 10} {
		name := fmt.Sprintf("fndsa%d", 1<<logn)
		var sk, vk []byte
		row("fndsa", name+"_keygen", timeLoop(func() {
			var err error
			if sk, vk, err = fndsa.KeyGen(logn, nil); err != nil {
				panic(err)
			}
		}), "us", "")
		var sig []byte
		row("fndsa", name+"_sign", timeLoop(func() { sig = fnSign(sk, msg) }), "us", "floating point, constant time")
		row("fndsa", name+"_verify", timeLoop(func() {
			if !fnVerify(vk, msg, sig) {
				panic("fndsa verify failed")
			}
		}), "us", "")
		var total atomic.Int64
		var stop atomic.Bool
		var wg sync.WaitGroup
		t0 := time.Now()
		for j := 0; j < tmax; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for !stop.Load() {
					if !fnVerify(vk, msg, sig) {
						panic("fndsa verify failed")
					}
					total.Add(1)
				}
			}()
		}
		time.Sleep(dur())
		stop.Store(true)
		wg.Wait()
		row("fndsa", name+"_verify_all", float64(total.Load())/time.Since(t0).Seconds(), "1/s", fmt.Sprintf("%d threads", tmax))
		row("fndsa", name+"_pubkey_size", float64(len(vk)), "B", "")
		row("fndsa", name+"_privkey_size", float64(len(sk)), "B", "")
		row("fndsa", name+"_sig_size", float64(len(sig)), "B", "fixed size (padded)")
	}
}

func partVotes() {
	tmax := runtime.GOMAXPROCS(0)
	fmt.Printf("# votes: one height's precommits; parallel = %d threads splitting the votes\n", tmax)
	ns := []int{4, 8, 20, 50, 100}
	if *quick {
		ns = []int{4, 8}
	}
	maxN := ns[len(ns)-1]
	msg := randBytes(160)
	// LMS keys: 8 distinct trees shared round-robin (verify cost does not depend on the key).
	nl := 8
	lk := make([]lms.LmsPrivateKey, nl)
	var wg sync.WaitGroup
	for i := range lk {
		wg.Add(1)
		go func(i int) { defer wg.Done(); lk[i] = mustKey(10, 4) }(i)
	}
	wg.Wait()
	ok32 := make([]*lmsown.PrivateKey, nl)
	ok24 := make([]*lmsown.PrivateKey, nl)
	for i := range ok32 {
		ok32[i] = ownKey(32, 4, 10, 0)
		ok24[i] = ownKey(24, 4, 10, 0)
	}
	vs := make([]validator, maxN)
	for i := range vs {
		ep, es, _ := ed25519.GenerateKey(crand.Reader)
		mp, ms, _ := mldsa65.GenerateKey(crand.Reader)
		ml := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(ms, msg, nil, false, ml); err != nil {
			panic(err)
		}
		ls, err := lk[i%nl].Sign(msg, nil)
		if err != nil {
			panic(err)
		}
		fs, fp, err := fndsa.KeyGen(9, nil)
		if err != nil {
			panic(err)
		}
		s32, err := ok32[i%nl].Sign(msg)
		if err != nil {
			panic(err)
		}
		s24, err := ok24[i%nl].Sign(msg)
		if err != nil {
			panic(err)
		}
		vs[i] = validator{ep, ed25519.Sign(es, msg), mp, ml, lk[i%nl].Public(), ls, fp, fnSign(fs, msg),
			ok32[i%nl].Public(), s32, ok24[i%nl].Public(), s24}
	}
	lsz, _ := vs[0].lmsSig.ToBytes()
	type mode struct {
		name  string
		check func(v *validator) bool
		bytes int
	}
	modes := []mode{
		{"ed25519", func(v *validator) bool { return ed25519.Verify(v.edPub, msg, v.edSig) }, 64},
		{"ed25519+lms", func(v *validator) bool {
			return ed25519.Verify(v.edPub, msg, v.edSig) && v.lmsPub.Verify(msg, v.lmsSig)
		}, 64 + len(lsz)},
		{"mldsa65", func(v *validator) bool { return mldsa65.Verify(v.mlPub, msg, nil, v.mlSig) }, mldsa65.SignatureSize},
		{"mldsa65+lms", func(v *validator) bool {
			return mldsa65.Verify(v.mlPub, msg, nil, v.mlSig) && v.lmsPub.Verify(msg, v.lmsSig)
		}, mldsa65.SignatureSize + len(lsz)},
		{"fndsa512", func(v *validator) bool { return fnVerify(v.fnPub, msg, v.fnSig) }, len(vs[0].fnSig)},
		{"fndsa512+lms", func(v *validator) bool {
			return fnVerify(v.fnPub, msg, v.fnSig) && v.lmsPub.Verify(msg, v.lmsSig)
		}, len(vs[0].fnSig) + len(lsz)},
		{"mldsa65+lmsown", func(v *validator) bool {
			return mldsa65.Verify(v.mlPub, msg, nil, v.mlSig) && lmsown.Verify(v.owPub, msg, v.owSig)
		}, mldsa65.SignatureSize + len(vs[0].owSig)},
		{"mldsa65+lmsown192", func(v *validator) bool {
			return mldsa65.Verify(v.mlPub, msg, nil, v.mlSig) && lmsown.Verify(v.o2Pub, msg, v.o2Sig)
		}, mldsa65.SignatureSize + len(vs[0].o2Sig)},
	}
	for _, n := range ns {
		set := vs[:n]
		for _, m := range modes {
			one := timeLoop(func() {
				for i := range set {
					if !m.check(&set[i]) {
						panic("vote verify failed: " + m.name)
					}
				}
			})
			par := timeLoop(func() {
				t := tmax
				if t > n {
					t = n
				}
				var wg sync.WaitGroup
				for j := 0; j < t; j++ {
					wg.Add(1)
					go func(j int) {
						defer wg.Done()
						for i := j; i < n; i += t {
							if !m.check(&set[i]) {
								panic("vote verify failed: " + m.name)
							}
						}
					}(j)
				}
				wg.Wait()
			})
			tag := fmt.Sprintf("n%d_%s", n, m.name)
			row("votes", tag+"_cpu_per_height", one, "us", "one thread, all precommits")
			row("votes", tag+"_wall_per_height", par, "us", fmt.Sprintf("%d threads", tmax))
			row("votes", tag+"_bytes_per_height", float64(n*m.bytes), "B", "signatures only")
		}
	}
}

func partKEM() {
	fmt.Println("# kem: one thread")
	var dk *mlkem.DecapsulationKey768
	row("kem", "mlkem768_keygen", timeLoop(func() { dk, _ = mlkem.GenerateKey768() }), "us", "")
	ek := dk.EncapsulationKey()
	var ct []byte
	row("kem", "mlkem768_encaps", timeLoop(func() { _, ct = ek.Encapsulate() }), "us", "")
	row("kem", "mlkem768_decaps", timeLoop(func() { dk.Decapsulate(ct) }), "us", "")
	row("kem", "mlkem768_ek_size", float64(len(ek.Bytes())), "B", "")
	row("kem", "mlkem768_ct_size", float64(len(ct)), "B", "")
	c := ecdh.X25519()
	k1, _ := c.GenerateKey(crand.Reader)
	k2, _ := c.GenerateKey(crand.Reader)
	row("kem", "x25519_keygen", timeLoop(func() { c.GenerateKey(crand.Reader) }), "us", "")
	row("kem", "x25519_shared", timeLoop(func() { k1.ECDH(k2.PublicKey()) }), "us", "")
}

type countConn struct {
	net.Conn
	r, w *atomic.Int64
}

func (c countConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.r.Add(int64(n))
	return n, err
}
func (c countConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.w.Add(int64(n))
	return n, err
}

func selfCert() tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pqbench"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"pqbench"}}
	der, err := x509.CreateCertificate(crand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		panic(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func partTLS() {
	fmt.Println("# tls: TLS 1.3 full handshakes, client and server in this process over 127.0.0.1, one at a time")
	cert := selfCert()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert},
		MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}})
	if err != nil {
		panic(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				c.(*tls.Conn).Handshake()
				io.Copy(io.Discard, c)
				c.Close()
			}(c)
		}
	}()
	pool := x509.NewCertPool()
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	pool.AddCert(leaf)
	for _, g := range []struct {
		name string
		id   tls.CurveID
	}{{"x25519", tls.X25519}, {"x25519mlkem768", tls.X25519MLKEM768}} {
		var rd, wr atomic.Int64
		n := 0
		cfg := &tls.Config{RootCAs: pool, ServerName: "pqbench", MinVersion: tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{g.id}}
		us := timeLoop(func() {
			raw, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				panic(err)
			}
			c := tls.Client(countConn{raw, &rd, &wr}, cfg)
			if err := c.Handshake(); err != nil {
				panic(fmt.Sprintf("handshake %s: %v", g.name, err))
			}
			c.Close()
			n++
		})
		row("tls", g.name+"_handshake", us, "us", "client + server CPU, loopback")
		row("tls", g.name+"_client_sent", float64(wr.Load())/float64(n), "B", "per handshake")
		row("tls", g.name+"_client_received", float64(rd.Load())/float64(n), "B", "per handshake")
	}
}

func main() {
	flag.Parse()
	host, _ := os.Hostname()
	_ = host // not printed: the host name stays on the machine
	fmt.Printf("# pqbench label=%s go=%s cpus=%d gomaxprocs=%d secs=%.1f quick=%v full=%v\n",
		*label, runtime.Version(), runtime.NumCPU(), runtime.GOMAXPROCS(0), *secs, *quick, *full)
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, l := range bytes.Split(b, []byte("\n")) {
			if bytes.HasPrefix(l, []byte("model name")) {
				fmt.Printf("# cpu %s\n", strings.TrimSpace(string(l[bytes.IndexByte(l, ':')+1:])))
				break
			}
		}
		fmt.Printf("# sha_ni %v avx2 %v\n", bytes.Contains(b, []byte(" sha_ni")), bytes.Contains(b, []byte(" avx2")))
	}
	fmt.Println("part\tname\tvalue\tunit\tnote")
	steps := []struct {
		p string
		f func()
	}{{"kem", partKEM}, {"tls", partTLS}, {"lms", partLMS}, {"hss", partHSS}, {"votes", partVotes}, {"lmsown", partLMSOwn}, {"fndsa", partFNDSA}, {"keygen", partKeygen}, {"lib", partLib}}
	for _, s := range steps {
		if want(s.p) {
			t0 := time.Now()
			s.f()
			fmt.Printf("# %s done in %.0f s\n", s.p, time.Since(t0).Seconds())
		}
	}
}
