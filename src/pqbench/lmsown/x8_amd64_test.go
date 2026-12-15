//go:build amd64 && !purego

package lmsown

import (
	"os"
	"testing"
)

// TestBlock8AVX2Forced runs the assembly even when CPUID does not report AVX2
// (LMSOWN_FORCE_AVX2=1, e.g. under an emulator that executes AVX2 anyway), then
// the full interop suite on it.
func TestBlock8AVX2Forced(t *testing.T) {
	if os.Getenv("LMSOWN_FORCE_AVX2") != "1" {
		t.Skip("set LMSOWN_FORCE_AVX2=1")
	}
	b, u := block8, useX8
	defer func() { block8, useX8 = b, u }()
	block8, useX8 = block8AVX2, true
	TestBlock8(t)
	TestKAT(t)
	interop(t)
}
