package main

// Part lib (W0 run 3): the released library github.com/abhijitkrm/leanlms
// v0.2.0, with the parameters chosen in D-8: two-level HSS, each level
// LMS_SHA256_M32_H20 with LMOTS_SHA256_N32_W4. It measures what run 2 could
// not: HSS signing through the Signer with a durable FileStore, the cost of
// each state write (fsync), the slowdown of verification while a height-20
// tree is built, a cold restart, and votes carrying HSS signatures.

import (
	crand "crypto/rand"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/abhijitkrm/leanlms"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

var stateDir = flag.String("dir", "", "folder for the lib part's state files (default: a new temporary folder, removed afterwards)")

var (
	l20 = leanlms.Level{LMS: leanlms.LMS_SHA256_M32_H20, OTS: leanlms.LMOTS_SHA256_N32_W4}
	l10 = leanlms.Level{LMS: leanlms.LMS_SHA256_M32_H10, OTS: leanlms.LMOTS_SHA256_N32_W4}
	l5  = leanlms.Level{LMS: leanlms.LMS_SHA256_M32_H5, OTS: leanlms.LMOTS_SHA256_N32_W4}
)

// pct returns the q-th quantile of sorted durations in microseconds.
func pct(d []time.Duration, q float64) float64 {
	if len(d) == 0 {
		return 0
	}
	i := int(q * float64(len(d)-1))
	return float64(d[i].Nanoseconds()) / 1e3
}

func latRows(name string, d []time.Duration, note string) {
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	row("lib", name+"_p50", pct(d, 0.50), "us", note)
	row("lib", name+"_p99", pct(d, 0.99), "us", note)
	row("lib", name+"_p999", pct(d, 0.999), "us", note)
	row("lib", name+"_max", pct(d, 1), "us", note)
}

func heapMiB() float64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return float64(m.HeapInuse) / (1 << 20)
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func partLib() {
	tmax := runtime.GOMAXPROCS(0)
	fmt.Printf("# lib: github.com/abhijitkrm/leanlms v0.2.0, HSS 20+20 SHA-256 W4 (D-8); hashing: %s\n", leanlms.Lanes())
	dir := *stateDir
	if dir == "" {
		d, err := os.MkdirTemp("", "pqbench-lib-")
		must(err)
		defer os.RemoveAll(d)
		dir = d
	}
	must(os.MkdirAll(dir, 0o700))
	msg := randBytes(160)
	levels := []leanlms.Level{l20, l20}
	if *quick {
		levels = []leanlms.Level{l10, l10}
	}
	h := levels[0].LMS.Height()

	// 1. Key generation and first start: GenerateKey builds the top tree,
	// NewSigner the first bottom tree.
	base := heapMiB()
	t0 := time.Now()
	key, err := leanlms.GenerateKey(nil, levels)
	must(err)
	row("lib", fmt.Sprintf("hss_%d_%d_keygen_top", h, h), time.Since(t0).Seconds(), "s", fmt.Sprintf("GenerateKey, %d threads", tmax))
	priv, err := key.MarshalBinary()
	must(err)
	statePath := filepath.Join(dir, "lms.state")
	os.Remove(statePath)
	store, err := leanlms.CreateFileStore(statePath, key.KeyID())
	must(err)
	t0 = time.Now()
	signer, err := leanlms.NewSigner(key, store, nil)
	must(err)
	row("lib", fmt.Sprintf("hss_%d_%d_first_start", h, h), time.Since(t0).Seconds(), "s", "NewSigner: builds the first bottom tree")
	row("lib", "signer_heap", heapMiB()-base, "MiB", "two trees in memory, no precompute")
	pub := key.PublicKey()
	row("lib", "hss_sig_size", float64(leanlms.HSSSignatureSize(levels)), "B", "")
	row("lib", "hss_pub_size", float64(len(pub)), "B", "")

	// 2. Signing through the Signer with the FileStore: every
	// ReserveAhead-th signature waits for a durable state write.
	n := int(20000 * *secs / 3)
	if *quick {
		n = 2000
	}
	lat := make([]time.Duration, n)
	var resv []time.Duration
	var sig []byte
	for i := 0; i < n; i++ {
		t := time.Now()
		sig, err = signer.Sign(msg)
		must(err)
		lat[i] = time.Since(t)
		if i%64 == 0 {
			resv = append(resv, lat[i])
		}
	}
	if !leanlms.VerifyHSS(pub, msg, sig) {
		panic("lib: signature does not verify")
	}
	row("lib", "sign_count", float64(n), "", "signatures timed, ReserveAhead 64, FileStore")
	latRows("sign_filestore", lat, "every signature")
	latRows("sign_with_state_write", resv, "the signatures that wrote the state (1 in 64)")
	must(signer.Close())

	// The state write alone: write the file, fsync it, rename, fsync the folder.
	fs, err := leanlms.OpenFileStore(statePath)
	must(err)
	id := key.KeyID()
	next, err := fs.Load(id[:])
	must(err)
	w := make([]time.Duration, 300)
	for i := range w {
		next += 64
		t := time.Now()
		must(fs.Reserve(id[:], next))
		w[i] = time.Since(t)
	}
	must(fs.Close())
	latRows("state_write", w, "FileStore.Reserve: write, fsync, rename, folder fsync")

	// 3. Cold restart: parse the private key (rebuilds the top tree), open
	// the state, build the bottom tree.
	key = nil
	runtime.GC()
	t0 = time.Now()
	k2, err := leanlms.ParsePrivateKey(priv)
	must(err)
	tParse := time.Since(t0)
	fs, err = leanlms.OpenFileStore(statePath)
	must(err)
	s2, err := leanlms.NewSigner(k2, fs, nil)
	must(err)
	row("lib", "restart_parse_key", tParse.Seconds(), "s", "ParsePrivateKey: rebuilds the top tree")
	row("lib", "restart_total", time.Since(t0).Seconds(), "s", "ParsePrivateKey + OpenFileStore + NewSigner, until the first signature can be made")
	sig2, err := s2.Sign(msg)
	must(err)
	if !leanlms.VerifyHSS(pub, msg, sig2) {
		panic("lib: signature after restart does not verify")
	}
	must(s2.Close())

	// 4. Verification: HSS (both levels checked) and the bottom LMS level
	// alone (the upper signature cached by the verifier, possible because it
	// changes only once per 2^h signatures).
	bpub, bsig := bottom(levels, sig)
	row("lib", "verify_hss", timeLoop(func() {
		if !leanlms.VerifyHSS(pub, msg, sig) {
			panic("verify")
		}
	}), "us", "one thread, both levels")
	row("lib", "verify_bottom_lms", timeLoop(func() {
		if !leanlms.Verify(bpub, msg, bsig) {
			panic("verify")
		}
	}), "us", "one thread, upper level cached")
	for _, t := range threadSteps(tmax) {
		row("lib", fmt.Sprintf("verify_hss_per_s_%dthreads", t), rate(t, func() {
			if !leanlms.VerifyHSS(pub, msg, sig) {
				panic("verify")
			}
		}), "1/s", "")
	}

	// 5. Verification while a bottom tree is built. NewSigner builds the
	// height-h bottom tree with SignerOptions.Threads, the same work the
	// Precompute background build does; one goroutine verifies meanwhile.
	idle := verifyLat(pub, msg, sig, nil)
	latRows("verify_idle", idle, "one goroutine, machine otherwise idle")
	bl := []leanlms.Level{l5, levels[1]}
	bk, err := leanlms.GenerateKey(nil, bl)
	must(err)
	seen := map[int]bool{}
	for _, t := range []int{tmax, tmax / 2, tmax / 4, 4} {
		if t < 1 || seen[t] {
			continue
		}
		seen[t] = true
		var done atomic.Bool
		var build time.Duration
		go func() {
			t0 := time.Now()
			s, err := leanlms.NewSigner(bk, &leanlms.MemoryStore{}, &leanlms.SignerOptions{Threads: t})
			must(err)
			build = time.Since(t0)
			s.Close()
			done.Store(true)
		}()
		d := verifyLat(pub, msg, sig, &done)
		row("lib", fmt.Sprintf("tree_build_h%d_%dthreads", levels[1].LMS.Height(), t), build.Seconds(), "s", "bottom tree, Threads")
		latRows(fmt.Sprintf("verify_during_build_%dthreads", t), d, "one goroutine while the tree builds")
	}

	// 6. Votes: one height's precommits, ML-DSA-65 plus an HSS 20+20
	// signature. Keys are two-level height 10+10 (same hashing per verify as
	// 20+20 but for 10 path hashes per level); sizes are those of 20+20.
	partLibVotes(levels, tmax)
}

func threadSteps(tmax int) []int {
	var ts []int
	for t := 1; t < tmax; t *= 2 {
		ts = append(ts, t)
	}
	return append(ts, tmax)
}

// verifyLat verifies on one goroutine until done is set (or, with done nil,
// for the timed loop) and returns each call's latency.
func verifyLat(pub, msg, sig []byte, done *atomic.Bool) []time.Duration {
	var d []time.Duration
	end := time.Now().Add(dur())
	for {
		if done != nil {
			if done.Load() {
				break
			}
		} else if time.Now().After(end) {
			break
		}
		t := time.Now()
		if !leanlms.VerifyHSS(pub, msg, sig) {
			panic("verify")
		}
		d = append(d, time.Since(t))
	}
	return d
}

// bottom splits a two-level HSS signature into the bottom public key and
// the bottom LMS signature.
func bottom(levels []leanlms.Level, sig []byte) (pub, s []byte) {
	o := 4 + levels[0].SignatureSize()
	p := levels[1].PublicKeySize()
	return sig[o : o+p], sig[o+p:]
}

func partLibVotes(levels []leanlms.Level, tmax int) {
	ns := []int{4, 8, 20, 50, 100}
	if *quick {
		ns = []int{4, 8}
	}
	maxN := ns[len(ns)-1]
	msg := randBytes(160)
	type val struct {
		mlPub      *mldsa65.PublicKey
		mlSig      []byte
		pub, sig   []byte
		bpub, bsig []byte
	}
	vl := []leanlms.Level{l10, l10}
	vs := make([]val, maxN)
	var wg sync.WaitGroup
	for i := range vs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			mp, ms, _ := mldsa65.GenerateKey(crand.Reader)
			ml := make([]byte, mldsa65.SignatureSize)
			must(mldsa65.SignTo(ms, msg, nil, false, ml))
			k, err := leanlms.GenerateKey(nil, vl)
			must(err)
			s, err := leanlms.NewSigner(k, &leanlms.MemoryStore{}, &leanlms.SignerOptions{Threads: 1})
			must(err)
			sig, err := s.Sign(msg)
			must(err)
			s.Close()
			bp, bs := bottom(vl, sig)
			vs[i] = val{mp, ml, k.PublicKey(), sig, bp, bs}
		}(i)
		if (i+1)%tmax == 0 {
			wg.Wait()
		}
	}
	wg.Wait()
	hssB := leanlms.HSSSignatureSize(levels)
	lmsB := levels[1].SignatureSize()
	modes := []struct {
		name  string
		check func(v *val) bool
		bytes int
		note  string
	}{
		{"mldsa65+hss", func(v *val) bool {
			return mldsa65.Verify(v.mlPub, msg, nil, v.mlSig) && leanlms.VerifyHSS(v.pub, msg, v.sig)
		}, mldsa65.SignatureSize + hssB, "HSS 20+20 bytes"},
		{"mldsa65+hss_cached", func(v *val) bool {
			return mldsa65.Verify(v.mlPub, msg, nil, v.mlSig) && leanlms.Verify(v.bpub, msg, v.bsig)
		}, mldsa65.SignatureSize + hssB, "HSS 20+20 bytes"},
		{"mldsa65+lms_one_level", func(v *val) bool {
			return mldsa65.Verify(v.mlPub, msg, nil, v.mlSig) && leanlms.Verify(v.bpub, msg, v.bsig)
		}, mldsa65.SignatureSize + lmsB, "one-level height-20 bytes"},
	}
	fmt.Printf("# lib votes: hss = both levels verified; hss_cached = upper level cached (same bytes on the wire); lms_one_level = a one-level height-20 key\n")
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
			row("lib", tag+"_cpu_per_height", one, "us", "one thread, all precommits")
			row("lib", tag+"_wall_per_height", par, "us", fmt.Sprintf("%d threads", tmax))
			row("lib", tag+"_bytes_per_height", float64(n*m.bytes), "B", "signatures only, "+m.note)
		}
	}
}
