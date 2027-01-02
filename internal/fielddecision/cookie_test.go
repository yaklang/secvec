package fielddecision

import "testing"

func TestCookieValueOnly(t *testing.T) {
	for _, x := range []struct {
		flags CookieForms
		n     int
		want  CookieShape
	}{
		{CookieForms{QuotedHex: true}, 20, CookieUncommitted},
		{CookieForms{Complete: true, QuotedHex: true}, 130, CookieOther},
		{CookieForms{Complete: true, QuotedHex: true}, 128, CookieIdentifier},
		{CookieForms{Complete: true, KeyHex: true}, 40, CookieIdentifier},
		{CookieForms{Complete: true, KeyHex: true, TransferPrefix: true}, 40, CookieOther},
		{CookieForms{Complete: true, ObjectHead: true, NumericMap: true}, 24, CookieMap},
		{CookieForms{Complete: true, ObjectHead: true, NumericMap: true, ContainsKey: true}, 24, CookieOther},
		{CookieForms{Complete: true, ObjectHead: true, NumericMap: true}, 4097, CookieOther},
	} {
		if CookieAdmission(x.n, x.flags) != x.want {
			t.Fatalf("case %+v/%d", x.flags, x.n)
		}
	}
	a := CookieToken{ValidAlphabet: true, Length: 262, Forms: CookieForms{Complete: true, ExcludedPosition: true}}
	if !a.Accept() {
		t.Fatal("early landmark")
	}
	a.Length++
	if a.Accept() {
		t.Fatal("landmark")
	}
	a.Separator = true
	a.Forms.Sensor = true
	if a.Accept() {
		t.Fatal("wrong policy")
	}
	a.AllowSensor = true
	if !a.Accept() {
		t.Fatal("independent sensor")
	}
	a.Forms.Complete = false
	if a.Accept() {
		t.Fatal("missing facts")
	}
}
