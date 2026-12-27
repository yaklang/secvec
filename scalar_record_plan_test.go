package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"testing"
)

func TestTokenPrefixKeysAndBudgets(t *testing.T) {
	data := []byte(`{"nested":{"alg":"other"},"alg":"t\u0065xt","kid":42,"kid":"later","Jku":"outer","x5u":"open`)
	h := selectTokenHeader(data)
	var buf [32]byte
	for _, c := range []struct {
		slot, limit    int
		want           string
		present, typed bool
	}{
		{0, 32, "text", true, false}, {0, 3, `t\u0065xt`, true, false},
		{1, 32, "", true, true}, {2, 32, "", false, false}, {3, 32, "", false, false},
	} {
		got, present, typed := h.value(c.slot, buf[:c.limit])
		if string(got) != c.want || present != c.present || typed != c.typed {
			t.Fatalf("slot %d got %q, %v, %v", c.slot, got, present, typed)
		}
	}
}

func TestTokenPrefixProjectionScope(t *testing.T) {
	data := []byte("record.seven.ending")
	var v fieldProjections
	v.origin = ragel.IdentifyField(data)
	got := v.tokenObservations(data)
	if !got.ready || got.first != 6 || got.second != 12 || got.general != 0 || got.role != 0 || got != v.tokens {
		t.Fatalf("wire observations %+v", got)
	}
	// Neither equal length nor the same start identifies a field view.
	b := []byte("recordXsevenXending")
	if other := v.tokenObservations(b); other.first != -1 || other.second != -1 || v.tokens != got {
		t.Fatalf("other field %+v", other)
	}
	if part := v.tokenObservations(data[:9]); part.first != 6 || part.second != -1 || v.tokens != got {
		t.Fatalf("subspan %+v", part)
	}
	v.reset()
	if v.tokens.ready || v.origin != (ragel.FieldOrigin{}) {
		t.Fatal("field observations survived reset")
	}
}

func TestTokenPrefixRoleOrder(t *testing.T) {
	var o tokenObservations
	o.add(tokenUnsigned, false)
	if o.proof([]byte("caption")).family != "" || o.proof([]byte("aUtHoRiZaTiOn")).family == "" {
		t.Fatal("role-specific evidence crossed the field boundary")
	}
	o.add(tokenReference, true)
	o.add(tokenKey, true)
	if o.role != tokenUnsigned || o.general != tokenReference || o.proof(nil) == o.proof([]byte("caption")) {
		t.Fatal("first qualifying observation did not survive both projections")
	}
}
