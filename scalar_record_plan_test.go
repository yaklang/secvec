package secvec

import "testing"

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
