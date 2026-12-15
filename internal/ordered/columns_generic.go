//go:build purego || race || (!arm64 && (!amd64 || amd64.v3))

package ordered

const vectorColumns = false

func columns(dst, a, b, c, d *float32, w *[4]float32, n int) { panic("unreachable") }
func column(dst, a *float32, n int, w float32)               { panic("unreachable") }
