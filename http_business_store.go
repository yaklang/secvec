//go:build minirehs_regions

package secvec

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
)

// This format is independent of the payload, HTTP security and profile
// formats. Bump the version when changing the projection or semantics.
const (
	legacyBusinessMagic  = "SVBC\x03"
	legacyBoundMagic     = "SVBC\x04"
	businessMagic        = "SVBC\x05"
	boundBusinessMagic   = "SVBC\x06" // 32-byte vocabulary fingerprint before the centers
	contentMagic         = "SVBC\x07"
	boundContentMagic    = "SVBC\x08"
	businessHeader       = len(businessMagic) + 7*4
	businessRecord       = 1 + 2*4 + 2*len(businessValues{}) + 4*bizSize
	contentRecord        = businessRecord + 2*len(businessPairs{})
	maxBusinessModelSize = businessHeader + (contentRecord+maxBusinessLabelBytes)*maxBusinessCenters*maxBusinessLabels + 2*sha256.Size
)

var errBusinessData = errors.New("secvec: invalid business model")

// MarshalBinary encodes labels, normalized centers, aggregate support
// and classification options. It never writes input requests, group IDs,
// or individual training examples. Protect these artifacts as model data.
func (m *HTTPBusinessModel) MarshalBinary() ([]byte, error) {
	if m.CenterCount() == 0 {
		return nil, errBusinessData
	}
	record := businessRecord
	magic, bound := businessMagic, boundBusinessMagic
	if m.legacy {
		magic, bound = legacyBusinessMagic, legacyBoundMagic
	} else if m.content {
		magic, bound = contentMagic, boundContentMagic
		record = contentRecord
	}
	out := make([]byte, 0, businessHeader+record*len(m.centers)+sha256.Size)
	if m.vocabulary != nil {
		magic = bound
	}
	out = append(out, magic...)
	word := func(v uint32) { out = binary.LittleEndian.AppendUint32(out, v) }
	word(uint32(bizSize))
	word(uint32(m.options.MaxCenters))
	word(uint32(m.options.MinGroups))
	word(math.Float32bits(m.options.MinSimilarity))
	word(math.Float32bits(m.options.MinMargin))
	word(m.joined)
	word(uint32(len(m.centers)))
	if m.vocabulary != nil {
		out = append(out, m.vocabulary[:]...)
	}
	for i := range m.centers {
		c := &m.centers[i]
		out = append(out, byte(len(c.label)))
		out = append(out, c.label...)
		word(uint32(c.groups))
		word(math.Float32bits(c.cohesion))
		for _, mask := range c.values {
			out = binary.LittleEndian.AppendUint16(out, mask)
		}
		if m.content {
			for _, mask := range c.ordered {
				out = binary.LittleEndian.AppendUint16(out, mask)
			}
		}
		for _, v := range c.vector {
			word(math.Float32bits(v))
		}
	}
	sum := sha256.Sum256(out)
	return append(out, sum[:]...), nil
}

// ParseHTTPBusinessModel restores a detached, shareable model. Verify
// provenance separately. The embedded checksum only detects corruption.
func ParseHTTPBusinessModel(data []byte) (*HTTPBusinessModel, error) {
	if len(data) < businessHeader+sha256.Size || len(data) > maxBusinessModelSize {
		return nil, errBusinessData
	}
	magic := string(data[:len(businessMagic)])
	legacy := magic == legacyBusinessMagic || magic == legacyBoundMagic
	content := magic == contentMagic || magic == boundContentMagic
	if !legacy && !content && magic != businessMagic && magic != boundBusinessMagic {
		return nil, errBusinessData
	}
	last := len(data) - sha256.Size
	sum := sha256.Sum256(data[:last])
	if !bytes.Equal(data[last:], sum[:]) {
		return nil, errBusinessData
	}
	b := data[len(businessMagic):last]
	word := func() uint32 {
		v := binary.LittleEndian.Uint32(b)
		b = b[4:]
		return v
	}
	if word() != uint32(bizSize) {
		return nil, errBusinessData
	}
	m := &HTTPBusinessModel{legacy: legacy, content: content}
	m.options = HTTPBusinessOptions{
		MaxCenters: int(word()), MinGroups: int(word()),
		MinSimilarity: math.Float32frombits(word()), MinMargin: math.Float32frombits(word()),
	}
	m.joined = word()
	n := int(word())
	if magic == boundBusinessMagic || magic == legacyBoundMagic || magic == boundContentMagic {
		if len(b) < sha256.Size {
			return nil, errBusinessData
		}
		v := [sha256.Size]byte(b)
		m.vocabulary = &v
		b = b[sha256.Size:]
	}
	record := businessRecord
	if content {
		record = contentRecord
	}
	if !m.options.valid() || n <= 0 || n > m.options.MaxCenters*maxBusinessLabels || len(b) < n*(record+1) {
		return nil, errBusinessData
	}
	m.centers = make([]businessCenter, n)
	var labels, modes int
	var prev string
	var joined uint32
	for i := range m.centers {
		if len(b) < record || len(b) < record+int(b[0]) {
			return nil, errBusinessData
		}
		c := &m.centers[i]
		k := int(b[0]) + 1
		c.label, b = string(b[1:k]), b[k:]
		c.groups, c.cohesion = int(word()), math.Float32frombits(word())
		if !validBusinessLabel(c.label) || c.label < prev || c.groups < 1 || c.groups > math.MaxInt32 ||
			!(c.cohesion > 0 && c.cohesion <= 1) {
			return nil, errBusinessData
		}
		if prev != c.label {
			labels++
			prev, modes = c.label, 0
		}
		modes++
		if labels > maxBusinessLabels || modes > m.options.MaxCenters {
			return nil, errBusinessData
		}
		for j := range c.values {
			c.values[j] = binary.LittleEndian.Uint16(b)
			b = b[2:]
		}
		if content {
			for j := range c.ordered {
				c.ordered[j] = binary.LittleEndian.Uint16(b)
				b = b[2:]
			}
		}
		var norm float64
		for j := range c.vector {
			x := math.Float32frombits(word())
			if !(x >= 0 && x <= 1) {
				return nil, errBusinessData
			}
			c.vector[j] = x
			norm += float64(x) * float64(x)
			if j >= bizJoined && x > 0 && c.groups >= m.options.MinGroups && c.cohesion >= m.options.MinSimilarity {
				joined |= 1 << (j - bizJoined)
			}
		}
		if math.Abs(norm-1) > 1e-5 {
			return nil, errBusinessData
		}
		for pair, mask := range c.ordered {
			if pair == speakerPair {
				if mask > 255 {
					return nil, errBusinessData
				}
				for j := 0; j < 8; j++ {
					if mask&(1<<j) != 0 && c.vector[bizMorph+j] == 0 {
						return nil, errBusinessData
					}
				}
				pair = messagePair
			}
			if mask != 0 && (c.groups < m.options.MinGroups || c.cohesion < m.options.MinSimilarity ||
				c.vector[bizRelation+pair] == 0 || c.vector[bizKey+2*pair] == 0 || c.vector[bizKey+2*pair+1] == 0) {
				return nil, errBusinessData
			}
		}
		for key := 0; key < 16; key++ {
			if (c.values[0]|c.values[1]|c.values[2])&(1<<key) != 0 &&
				(c.groups < m.options.MinGroups || c.cohesion < m.options.MinSimilarity || c.vector[bizKey+key] == 0 || c.vector[bizRelation+key/2] == 0) {
				return nil, errBusinessData
			}
		}
	}
	if len(b) != 0 || m.joined&^joined != 0 {
		return nil, errBusinessData
	}
	return m, nil
}
