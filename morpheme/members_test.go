package morpheme

import (
	"strings"
	"testing"
)

func TestMemberTableIdentity(t *testing.T) {
	var s MemberTable
	key, val := []byte("mode"), []byte("true")
	s.Bind(17, key, AtomKeywordCandidate, val, true)
	key[0], val[0] = 'a', 'x'
	for _, tc := range []struct {
		scope       int
		name, value string
		kind        AtomKind
		want        ValueRelation
		decoded     bool
	}{
		{17, "mode", "true", AtomKeywordCandidate, ValRelEqual, true},
		{17, "mode", "false", AtomKeywordCandidate, ValRelNotEqual, true},
		{17, "mode", "true", AtomStringLiteralCandidate, ValRelNotEqual, true},
		{18, "mode", "false", AtomKeywordCandidate, ValRelUnknown, false},
		{17, "Mode", "false", AtomKeywordCandidate, ValRelUnknown, false},
		{17, "mode", strings.Repeat("x", MaxVerifySpanBytes+1), AtomStringLiteralCandidate, ValRelUnknown, false},
		{17, strings.Repeat("k", MaxVerifySpanBytes+1), "value", AtomStringLiteralCandidate, ValRelUnknown, false},
	} {
		v, d := s.Bind(tc.scope, []byte(tc.name), tc.kind, []byte(tc.value), false)
		if v != tc.want || d != tc.decoded {
			t.Errorf("%+v got %v %t", tc, v, d)
		}
	}
	for i := 0; i <= MaxSymbolSlots; i++ {
		s.Bind(120+i, []byte("mode"), AtomInteger, []byte("2"), false)
	}
	if v, _ := s.Bind(120+MaxSymbolSlots, []byte("mode"), AtomInteger, []byte("1"), false); v != ValRelUnknown {
		t.Error("invented identity after capacity")
	}
}
