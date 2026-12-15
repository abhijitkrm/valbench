//go:build amd64 && !purego

package lmsown

import "golang.org/x/sys/cpu"

//go:noescape
func block8AVX2(w *[16][8]uint32, out *[8][8]uint32, k *[64][8]uint32, iv *[8][8]uint32)

func init() {
	if cpu.X86.HasAVX2 {
		block8 = block8AVX2
		useX8 = true
	}
}
