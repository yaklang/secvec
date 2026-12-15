//go:build purego || race || !arm64

package ordered

type Rows struct{}

func Pack(weights []float32, rows, cols int) *Rows { return nil }

type VerifiedRows struct{}

func (p *Rows) Verify(weights []float32) VerifiedRows                 { return VerifiedRows{} }
func (v VerifiedRows) Dense(dst []float64, base int, x []float64) int { return 0 }
