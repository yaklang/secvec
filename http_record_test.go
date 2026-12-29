//go:build minirehs_regions

package secvec

import (
	"testing"
)

func TestRecordProtobufShape(t *testing.T) {
	// The single child's validity can be established deeper than the
	// extraction limit. Invalid nested prefixes must not become fields.
	good, bad := []byte{8, 128, 1, 16, 1}, []byte{8, 128}
	for i := 0; i < 40; i++ {
		good, bad = rpcTestScalar(string(good)), rpcTestScalar(string(bad))
	}
	if !isValidProtoSubmessage(good) || isValidProtoSubmessage(bad) {
		t.Fatal("nested schema check changed")
	}
	if !isValidProtoSubmessage([]byte{11, 10, 1, 'a', 12}) {
		t.Fatal("closed group not recognized")
	}
}
