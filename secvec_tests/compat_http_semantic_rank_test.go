//go:build minirehs_regions

package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"

	"testing"

	"github.com/yaklang/secvec"
)

func semanticTeacher(t testing.TB) *secvec.PayloadSemanticRankModel {
	t.Helper()
	body, _ := semanticFixture()
	m, err := secvec.DecodePayloadSemanticRankModel(rankSeal(body))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func semanticHTTPMember(feature uint16, bias, cut float64) []byte {
	b := jointMember(feature, bias, cut)
	copy(b, "SVHSRF01")
	binary.LittleEndian.PutUint16(b[8:], 400)
	return rankSeal(b[:len(b)-sha256.Size])
}

func semanticHTTPBundle(m *secvec.PayloadSemanticRankModel, members ...[]byte) []byte {
	b := binary.LittleEndian.AppendUint32([]byte("SVHSRM01"), uint32(len(members)))
	digest := m.ModelDigest()
	b = append(b, digest[:]...)
	for _, v := range members {
		b = binary.LittleEndian.AppendUint32(b, uint32(len(v)))
		b = append(b, v...)
	}
	return rankSeal(b)
}
