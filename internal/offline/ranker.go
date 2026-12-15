package offline

import (
	"io"
	"os"
)

// ReadRanker reads at most one byte beyond the maximum bundle length.
// The extra byte allows the decoder to reject an oversized file.
func ReadRanker(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, (4<<20)+1))
}
