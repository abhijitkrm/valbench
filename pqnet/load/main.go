// pqload: steady EVM transfer load for the PQ consensus bench.
//
//	pqload -genesis -n 1024 > accounts.json   funded accounts, for genesis bulk-add-genesis-account
//	pqload -rpc URL[,URL...] -n 1024 -tps 200 -dur 3600s
//
// Keys are derived from -seed, so genesis and the load agree without files.
// Each account has at most -inflight transfers not yet in a block; a watcher
// reads every account's nonce from the chain, and an account whose nonce has
// not moved for -stuck is reset to the chain's nonce (its unincluded transfers
// are sent again). So a dropped transfer never blocks an account for good, and
// the rate that reaches blocks is reported, not only the rate sent.
package main

import (
	"context"
	"crypto/ecdsa"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cosmos/cosmos-sdk/types/bech32"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
)

func key(seed string, i int) *ecdsa.PrivateKey {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, uint32(i))
	k, err := crypto.ToECDSA(crypto.Keccak256([]byte(seed), b))
	if err != nil {
		panic(err)
	}
	return k
}

type account struct {
	mu     sync.Mutex
	key    *ecdsa.PrivateKey
	addr   common.Address
	next   uint64 // next nonce to send
	chain  uint64 // nonce the chain reports (transfers included)
	moved  time.Time
	resets int
}

func main() {
	gen := flag.Bool("genesis", false, "print the accounts as JSON for bulk-add-genesis-account and exit")
	n := flag.Int("n", 1024, "number of sending accounts")
	seed := flag.String("seed", "pqbench", "key seed")
	rpcs := flag.String("rpc", "http://127.0.0.1:8545", "comma-separated JSON-RPC URLs")
	tps := flag.Float64("tps", 100, "target transfers per second")
	dur := flag.Duration("dur", time.Minute, "how long to send")
	inflight := flag.Uint64("inflight", 4, "most transfers per account not yet in a block")
	stuck := flag.Duration("stuck", 60*time.Second, "reset an account whose chain nonce has not moved for this long")
	flag.Parse()
	if *gen {
		type coin struct {
			Denom  string `json:"denom"`
			Amount string `json:"amount"`
		}
		type acct struct {
			Address string `json:"address"`
			Coins   []coin `json:"coins"`
		}
		out := make([]acct, *n)
		for i := range out {
			a := crypto.PubkeyToAddress(key(*seed, i).PublicKey)
			b, err := bech32.ConvertAndEncode("cosmos", a.Bytes())
			if err != nil {
				panic(err)
			}
			out[i] = acct{b, []coin{{"atest", "1000000000000000000000000"}}}
		}
		js, _ := json.Marshal(out)
		fmt.Println(string(js))
		return
	}
	ctx := context.Background()
	var cs []*ethclient.Client
	for _, u := range strings.Split(*rpcs, ",") {
		c, err := ethclient.Dial(u)
		if err != nil {
			fmt.Fprintln(os.Stderr, "dial", u, err)
			os.Exit(1)
		}
		cs = append(cs, c)
	}
	chainID, err := cs[0].ChainID(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "chain id:", err)
		os.Exit(1)
	}
	accts := make([]*account, *n)
	for i := range accts {
		k := key(*seed, i)
		a := &account{key: k, addr: crypto.PubkeyToAddress(k.PublicKey), moved: time.Now()}
		a.chain, err = cs[0].NonceAt(ctx, a.addr, nil)
		if err != nil {
			fmt.Fprintln(os.Stderr, "nonce:", err)
			os.Exit(1)
		}
		a.next = a.chain
		accts[i] = a
	}
	gp, err := cs[0].SuggestGasPrice(ctx)
	if err != nil {
		gp = big.NewInt(10_000_000)
	}
	fee := new(big.Int).Mul(gp, big.NewInt(4))
	signer := types.LatestSignerForChainID(chainID)
	var sent, failed, skipped atomic.Int64
	var included atomic.Uint64
	var mu sync.Mutex
	lastErr := ""
	done := make(chan struct{})

	// Watcher: read each new block once; a transfer's sender and nonce say
	// which account moved. One request per block, not per account.
	byAddr := make(map[common.Address]*account, len(accts))
	for _, a := range accts {
		byAddr[a.addr] = a
	}
	go func() {
		last, err := cs[0].BlockNumber(ctx)
		for err != nil {
			time.Sleep(time.Second)
			last, err = cs[0].BlockNumber(ctx)
		}
		var total uint64
		tick := time.NewTicker(500 * time.Millisecond)
		for {
			select {
			case <-done:
				return
			case <-tick.C:
			}
			head, err := cs[0].BlockNumber(ctx)
			if err != nil {
				continue
			}
			for h := last + 1; h <= head; h++ {
				b, err := cs[0].BlockByNumber(ctx, new(big.Int).SetUint64(h))
				if err != nil {
					break
				}
				for _, tx := range b.Transactions() {
					from, err := types.Sender(signer, tx)
					if err != nil {
						continue
					}
					if a := byAddr[from]; a != nil {
						a.mu.Lock()
						if tx.Nonce()+1 > a.chain {
							total += tx.Nonce() + 1 - a.chain
							a.chain, a.moved = tx.Nonce()+1, time.Now()
						}
						a.mu.Unlock()
					}
				}
				last = h
			}
			included.Store(total)
			// An account with transfers out but no progress for -stuck is
			// reset to its chain nonce (dropped transfers are sent again).
			for _, a := range accts {
				a.mu.Lock()
				if a.next > a.chain && time.Since(a.moved) > *stuck {
					a.next, a.moved = a.chain, time.Now()
					a.resets++
				}
				a.mu.Unlock()
			}
		}
	}()
	go func() {
		t := time.NewTicker(10 * time.Second)
		var ps int64
		var pi uint64
		for range t.C {
			s, in := sent.Load(), included.Load()
			mu.Lock()
			e := lastErr
			lastErr = ""
			mu.Unlock()
			fmt.Printf("%s sent %d (+%.0f/s) included %d (+%.0f/s) failed %d waiting %d %s\n", time.Now().UTC().Format("15:04:05"),
				s, float64(s-ps)/10, in, float64(in-pi)/10, failed.Load(), skipped.Load(), e)
			ps, pi = s, in
		}
	}()
	sem := make(chan struct{}, 256)
	var wg sync.WaitGroup
	per := time.Duration(float64(time.Second) / *tps)
	end := time.Now().Add(*dur)
	next := time.Now()
	j := 0
	for i := 0; time.Now().Before(end); i++ {
		next = next.Add(per)
		if d := time.Until(next); d > 0 {
			time.Sleep(d)
		}
		// Next account with room for another transfer.
		var a *account
		var nonce uint64
		for tries := 0; tries < len(accts); tries++ {
			x := accts[j%len(accts)]
			j++
			x.mu.Lock()
			if x.next-x.chain < *inflight {
				a, nonce = x, x.next
				x.next++
				x.mu.Unlock()
				break
			}
			x.mu.Unlock()
		}
		if a == nil {
			skipped.Add(1) // every account is full: the chain is not keeping up
			continue
		}
		// Recipients well above the reserved range (precompiles and module accounts
		// sit at low addresses and refuse funds).
		to := common.BigToAddress(big.NewInt(int64(0x1000000 + i%5000)))
		tx := types.NewTx(&types.DynamicFeeTx{ChainID: chainID, Nonce: nonce, GasTipCap: big.NewInt(1), GasFeeCap: fee, Gas: 21000, To: &to, Value: big.NewInt(1)})
		stx, err := types.SignTx(tx, signer, a.key)
		if err != nil {
			panic(err)
		}
		c := cs[i%len(cs)]
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			if err := c.SendTransaction(ctx, stx); err != nil {
				failed.Add(1)
				mu.Lock()
				lastErr = err.Error()
				mu.Unlock()
				return
			}
			sent.Add(1)
		}()
	}
	wg.Wait()
	time.Sleep(3 * time.Second)
	close(done)
	resets := 0
	for _, a := range accts {
		resets += a.resets
	}
	fmt.Printf("done sent %d included %d failed %d waiting %d resets %d\n", sent.Load(), included.Load(), failed.Load(), skipped.Load(), resets)
}
