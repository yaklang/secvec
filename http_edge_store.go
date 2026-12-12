//go:build minirehs_regions

package secvec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// Only approved serving rules and their predecessor are portable.
// Neither learner statistics, examples, feedback ledgers nor shadows
// belong in a release image.
const (
	edgeFileHeader = "SVEDGE01"
	edgeRecordSize = 16 + 8 + 3*len(edgeVector{}) + 4
	edgeFileLimit  = 256 + 2*maxEdgeFields*edgeRecordSize
)

var ErrEdgeImage = errors.New("secvec: invalid or unauthenticated edge image")

func (e *HTTPEdge) aead() (cipher.AEAD, error) {
	if e == nil || e.detector == nil {
		return nil, ErrEdgeMismatch
	}
	b, err := aes.NewCipher(e.storageKey[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func appendEdgeModel(b []byte, m *edgeModel) []byte {
	if m == nil {
		return append(b, 0)
	}
	b = append(b, byte(m.method))
	b = binary.LittleEndian.AppendUint64(b, m.version)
	b = binary.LittleEndian.AppendUint64(b, uint64(m.until))
	b = binary.LittleEndian.AppendUint32(b, uint32(len(m.rules)))
	keys := make([]edgeIndex, 0, len(m.rules))
	for k := range m.rules {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b edgeIndex) int {
		if c := bytes.Compare(a.field[:], b.field[:]); c != 0 {
			return c
		}
		switch {
		case a.branch < b.branch:
			return -1
		case a.branch > b.branch:
			return 1
		}
		return 0
	})
	for _, k := range keys {
		r := m.rules[k]
		b = append(b, k.field[:]...)
		b = binary.LittleEndian.AppendUint64(b, k.branch)
		b = append(b, r.low[:]...)
		b = append(b, r.high[:]...)
		b = append(b, r.center[:]...)
		b = binary.LittleEndian.AppendUint32(b, r.radius)
	}
	return b
}

// Seal returns a randomly nonced, authenticated encrypted checkpoint and
// its high-water mark. A rollback to the base detector is a persistable
// tombstone. Store the mark separately in trusted monotone storage. An
// image alone cannot prevent replay after a restart. Serialize checkpoint
// writes with operator changes. Limit each key to fewer than 2^32 seals.
func (e *HTTPEdge) Seal() ([]byte, uint64, error) {
	a, err := e.aead()
	if err != nil {
		return nil, 0, err
	}
	s := e.state.Load()
	if s.floor == 0 || s.shadow != nil {
		return nil, 0, ErrEdgeVersion
	}
	now := time.Now().Unix()
	if s.live != nil && !s.live.validAt(now) {
		return nil, 0, ErrEdgeVersion
	}
	prev := s.previous
	if !prev.validAt(now) {
		prev = nil
	}
	plain := binary.LittleEndian.AppendUint64(nil, s.floor)
	plain = appendEdgeModel(plain, s.live)
	plain = appendEdgeModel(plain, prev)
	defer clear(plain)
	prefix := make([]byte, len(edgeFileHeader)+a.NonceSize(), len(edgeFileHeader)+a.NonceSize()+len(plain)+a.Overhead())
	copy(prefix, edgeFileHeader)
	nonce := prefix[len(edgeFileHeader):]
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, 0, err
	}
	data := a.Seal(prefix, nonce, plain, e.domain[:])
	if e.state.Load() != s || s.live != nil && s.live.revoked() || prev != nil && prev.revoked() {
		return nil, 0, ErrEdgeVersion
	}
	return data, s.floor, nil
}

func (e *HTTPEdge) readModel(data *[]byte) (*edgeModel, error) {
	b := *data
	if len(b) < 1 {
		return nil, ErrEdgeImage
	}
	if b[0] == 0 {
		*data = b[1:]
		return nil, nil
	}
	method := EdgeMethod(b[0])
	if len(b) < 21 || method != EdgeProfile && method != EdgeIncremental {
		return nil, ErrEdgeImage
	}
	version, until, n := binary.LittleEndian.Uint64(b[1:]), int64(binary.LittleEndian.Uint64(b[9:])), binary.LittleEndian.Uint32(b[17:])
	b = b[21:]
	if version == 0 || version >= ^uint64(0)-1 || until <= 0 || n == 0 || n > maxEdgeFields || int(n) > len(b)/edgeRecordSize {
		return nil, ErrEdgeImage
	}
	m := &edgeModel{domain: e.domain, method: method, version: version, until: until, rules: make(map[edgeIndex]edgeRule, n)}
	for i := uint32(0); i < n; i++ {
		k := edgeIndex{edgeID(b[:16]), binary.LittleEndian.Uint64(b[16:])}
		r := edgeRule{edgeVector(b[24:56]), edgeVector(b[56:88]), edgeVector(b[88:120]), binary.LittleEndian.Uint32(b[120:])}
		if _, ok := m.rules[k]; ok || byte(k.branch) < 1 || byte(k.branch) > 2 || r.radius == 0 || r.radius > edgeRadiusLimit ||
			method == EdgeProfile && r.radius != edgeRadiusLimit {
			return nil, ErrEdgeImage
		}
		for j, z := range r.center {
			if z < r.low[j] || z > r.high[j] {
				return nil, ErrEdgeImage
			}
		}
		m.rules[k] = r
		b = b[edgeRecordSize:]
	}
	*data = b
	return m, nil
}

// Restore installs a complete checkpoint on a fresh edge only. minimum
// must be the externally recorded nonzero high-water mark. Never accept
// an image, mark or key supplied by a request.
func (e *HTTPEdge) Restore(image []byte, minimum uint64) error {
	a, err := e.aead()
	if err != nil {
		return err
	}
	old := e.state.Load()
	if minimum == 0 || old.floor != 0 {
		return ErrEdgeVersion
	}
	n := len(edgeFileHeader) + a.NonceSize()
	if len(image) < n+a.Overhead()+10 || len(image) > edgeFileLimit || string(image[:len(edgeFileHeader)]) != edgeFileHeader {
		return ErrEdgeImage
	}
	plain, err := a.Open(nil, image[len(edgeFileHeader):n], image[n:], e.domain[:])
	if err != nil {
		return ErrEdgeImage
	}
	defer clear(plain)
	next := &edgeState{floor: binary.LittleEndian.Uint64(plain)}
	if next.floor < minimum {
		return ErrEdgeVersion
	}
	b := plain[8:]
	if next.live, err = e.readModel(&b); err != nil {
		return err
	}
	if next.previous, err = e.readModel(&b); err != nil {
		return err
	}
	if len(b) != 0 || next.live == nil && next.previous != nil || next.live != nil && next.live.version > next.floor ||
		next.previous != nil && next.previous.version >= next.live.version {
		return ErrEdgeImage
	}
	now := time.Now().Unix()
	if next.live != nil && !next.live.validAt(now) {
		return ErrEdgeVersion
	}
	if !next.previous.validAt(now) {
		next.previous = nil
	}
	if !e.state.CompareAndSwap(old, next) {
		return ErrEdgeVersion
	}
	return nil
}

// Save writes a new 0600 file in the same trusted directory and renames
// it atomically. Persist the returned mark separately. An error from
// directory sync can occur after the rename. Serialize writers per path.
func (e *HTTPEdge) Save(path string) (uint64, error) {
	image, mark, err := e.Seal()
	if err != nil {
		return 0, err
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".secvec-edge-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(image); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return 0, err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return 0, err
	}
	d, err := os.Open(dir)
	if err != nil {
		return mark, err
	}
	defer d.Close()
	return mark, d.Sync()
}

// Load bounds the read before authentication. The file must be a regular
// file from a trusted directory with no group or other permissions.
func (e *HTTPEdge) Load(path string, minimum uint64) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > int64(edgeFileLimit) {
		return ErrEdgeImage
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(edgeFileLimit+1)))
	if err != nil {
		return err
	}
	return e.Restore(b, minimum)
}
