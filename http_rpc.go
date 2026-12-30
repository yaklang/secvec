package secvec

import (
	"github.com/yaklang/secvec/plans"
)

// Only the inline detector uses strict RPC framing. Legacy dissections
// continue to expose their original bounded, best-effort field set.
type rpcFormat = plans.RPCFormat

type rpcCoding uint8

const (
	rpcIdentity rpcCoding = iota + 1
	rpcGzip
	rpcDeflate
	rpcUnsupported
)

func (c *rpcCoding) set(b []byte) {
	switch {
	case *c != 0:
		*c = rpcUnsupported
	case httpEqualFold(b, "gzip"):
		*c = rpcGzip
	case httpEqualFold(b, "deflate"):
		*c = rpcDeflate
	case httpEqualFold(b, "identity"):
		*c = rpcIdentity
	default:
		*c = rpcUnsupported
	}
}

// restoreLatin1 rejects replacement characters, overlong sequences,
// and code points outside the original byte domain. Borrow disjoint
// scratch storage only when the input actually contains a high byte.
func (pb *httpParamBatch) restoreLatin1(raw []byte) []byte {
	var dst []byte
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= 0x80 {
			if c != 0xc2 && c != 0xc3 || i+1 == len(raw) || raw[i+1]&0xc0 != 0x80 {
				return nil
			}
			if dst == nil {
				dst = append(pb.decodeSpace(len(raw)), raw[:i]...)
			}
			i++
			c = (c&3)<<6 | raw[i]&0x3f
		}
		if dst != nil {
			dst = append(dst, c)
		}
	}
	return dst
}
