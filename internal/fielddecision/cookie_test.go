package fielddecision

import "testing"

func TestCookieValueOnly(t *testing.T) {
	for _, x := range []struct {
		flags uint16
		n     int
		want  CookieShape
	}{
		{CookieQuotedHex, 20, CookieUncommitted},
		{CookieComplete | CookieQuotedHex, 130, CookieOther},
		{CookieComplete | CookieQuotedHex, 128, CookieIdentifier},
		{CookieComplete | CookieKeyHex, 40, CookieIdentifier},
		{CookieComplete | CookieKeyHex | CookieTransferPrefix, 40, CookieOther},
		{CookieComplete | CookieObjectHead | CookieNumericMap, 24, CookieMap},
		{CookieComplete | CookieObjectHead | CookieNumericMap | CookieContainsKey, 24, CookieOther},
		{CookieComplete | CookieObjectHead | CookieNumericMap, 4097, CookieOther},
	} {
		if CookieAdmission(x.n, x.flags) != x.want {
			t.Fatalf("case %x/%d", x.flags, x.n)
		}
	}
	a := CookieToken{ValidAlphabet: true, Length: 262, Forms: CookieComplete | CookieExcludedPosition}
	if !a.Accept() {
		t.Fatal("early landmark")
	}
	a.Length++
	if a.Accept() {
		t.Fatal("landmark")
	}
	a.Separator = true
	a.Forms |= CookieSensor
	if a.Accept() {
		t.Fatal("wrong policy")
	}
	a.AllowSensor = true
	if !a.Accept() {
		t.Fatal("independent sensor")
	}
	a.Forms &^= CookieComplete
	if a.Accept() {
		t.Fatal("missing facts")
	}
}
