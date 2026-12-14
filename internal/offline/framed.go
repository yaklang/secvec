// Package offline reads binary-preserving evaluation inputs. It has no
// network dependencies. The label bit is only a projection of a dataset's
// annotation and must never participate in inference.
package offline

import (
	"encoding/binary"
	"errors"
	"io"
)

type Frame struct {
	ID    uint32
	Label byte
	Raw   []byte
}

// ReadFrame reads one [u32 ID, u8 label, u32 size, bytes] record, big
// endian. An empty payload is distinct from an incomplete frame. When
// reuse is non-nil the next call can overwrite the previous frame bytes.
func ReadFrame(r io.Reader, limit int64, reuse []byte) (Frame, error) {
	var h [9]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return Frame{}, err
	}
	if h[4] > 1 {
		return Frame{}, errors.New("invalid label")
	}
	n := int64(binary.BigEndian.Uint32(h[5:]))
	if n > limit || int64(int(n)) != n {
		return Frame{}, errors.New("record exceeds byte limit")
	}
	if int64(cap(reuse)) < n {
		reuse = make([]byte, n)
	}
	b := reuse[:n:n]
	if _, err := io.ReadFull(r, b); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return Frame{}, err
	}
	return Frame{binary.BigEndian.Uint32(h[:]), h[4], b}, nil
}
