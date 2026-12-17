// pqcheck: re-verify every commit of a CometBFT chain outside the node (test C-2).
//
//	pqcheck -rpc http://node1:26657 -chain-id pqbench-1 -from 2 -to 500
//
// For each height: the signed header and the validator set from RPC; the header's
// validators hash must match the set, the commit's block ID must be the header's
// hash, and every signature in the commit must verify (types.VerifyCommit checks
// all of them, not only 2/3). A self-test first flips one byte of one signature
// and expects the verification to fail, so a verifier that accepts anything is
// caught. Prints one JSON summary line.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"

	rpchttp "github.com/cometbft/cometbft/rpc/client/http"
	"github.com/cometbft/cometbft/types"
)

type summary struct {
	From, To        int64
	Heights         int64
	Verified        int64
	Failures        []string
	SigBytesByType  map[string]map[int]int64 // key type -> signature length -> count
	AbsentSigs      int64
	SelfTestRejects bool
	ValidatorSets   map[string]int64 // sorted key types joined -> heights
}

func main() {
	rpc := flag.String("rpc", "http://127.0.0.1:26657", "CometBFT RPC")
	chainID := flag.String("chain-id", "pqbench-1", "chain ID")
	from := flag.Int64("from", 2, "first height")
	to := flag.Int64("to", 0, "last height (0 = latest - 1)")
	flag.Parse()
	c, err := rpchttp.New(*rpc, "/websocket")
	if err != nil {
		fail(err)
	}
	ctx := context.Background()
	if *to == 0 {
		st, err := c.Status(ctx)
		if err != nil {
			fail(err)
		}
		*to = st.SyncInfo.LatestBlockHeight - 1
	}
	s := summary{From: *from, To: *to, SigBytesByType: map[string]map[int]int64{}, ValidatorSets: map[string]int64{}}
	for h := *from; h <= *to; h++ {
		s.Heights++
		hh := h
		cm, err := c.Commit(ctx, &hh)
		if err != nil {
			s.Failures = append(s.Failures, fmt.Sprintf("h%d commit: %v", h, err))
			continue
		}
		var vs []*types.Validator
		for page := 1; ; page++ {
			p, pp := page, 100
			r, err := c.Validators(ctx, &hh, &p, &pp)
			if err != nil {
				s.Failures = append(s.Failures, fmt.Sprintf("h%d validators: %v", h, err))
				break
			}
			vs = append(vs, r.Validators...)
			if len(vs) >= r.Total {
				break
			}
		}
		vals := types.NewValidatorSet(vs)
		sh := cm.SignedHeader
		if string(sh.ValidatorsHash) != string(vals.Hash()) {
			s.Failures = append(s.Failures, fmt.Sprintf("h%d validators hash mismatch", h))
			continue
		}
		if string(sh.Commit.BlockID.Hash) != string(sh.Header.Hash()) {
			s.Failures = append(s.Failures, fmt.Sprintf("h%d commit block ID is not the header hash", h))
			continue
		}
		var kinds []string
		for _, v := range vals.Validators {
			kinds = append(kinds, v.PubKey.Type())
		}
		sort.Strings(kinds)
		s.ValidatorSets[fmt.Sprint(kinds)]++
		for i, cs := range sh.Commit.Signatures {
			if cs.BlockIDFlag == types.BlockIDFlagAbsent {
				s.AbsentSigs++
				continue
			}
			t := vals.Validators[i].PubKey.Type()
			if s.SigBytesByType[t] == nil {
				s.SigBytesByType[t] = map[int]int64{}
			}
			s.SigBytesByType[t][len(cs.Signature)]++
		}
		if err := vals.VerifyCommit(*chainID, sh.Commit.BlockID, h, sh.Commit); err != nil {
			s.Failures = append(s.Failures, fmt.Sprintf("h%d verify: %v", h, err))
			continue
		}
		s.Verified++
		if h == *from {
			// Self-test: a commit with one flipped signature byte must not verify.
			bad := *sh.Commit
			bad.Signatures = append([]types.CommitSig(nil), sh.Commit.Signatures...)
			for i := range bad.Signatures {
				if bad.Signatures[i].BlockIDFlag == types.BlockIDFlagCommit {
					sig := append([]byte(nil), bad.Signatures[i].Signature...)
					sig[len(sig)/2] ^= 0x01
					bad.Signatures[i].Signature = sig
					break
				}
			}
			s.SelfTestRejects = vals.VerifyCommit(*chainID, bad.BlockID, h, &bad) != nil
		}
	}
	js, _ := json.Marshal(s)
	fmt.Println(string(js))
	if len(s.Failures) > 0 || !s.SelfTestRejects {
		os.Exit(1)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "pqcheck:", err)
	os.Exit(2)
}
