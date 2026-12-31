//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// These two labels are built entirely from a committed name. The test keeps
// the next reset separate from the borrow, exactly like a region subscriber.
func frameTestName(b *httpParamBatch, key string) string {
	v := b.allocScratch(len(key) + 3)
	v[0] = '"'
	copy(v[1:], key)
	copy(v[len(v)-2:], "\":")
	return b.fieldString(v)
}
func copyTestHeader(b *httpParamBatch, key []byte) string {
	v := b.allocScratch(len(key))
	copy(v, key)
	return b.fieldString(v)
}
func contractTextFrame(b *httpParamBatch, raw []byte, budget int) (httpDecoded, []byte) {
	dst := b.decodeSpace(min(len(raw), budget))
	f := ragel.StandardBase64(raw, dst[:cap(dst)])
	if f.Status != 0 {
		return httpDecoded{issue: HTTPPayloadLimit}, raw
	}
	return httpDecoded{data: dst[:f.Written:f.Written]}, nil
}
