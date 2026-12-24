package secvec

import "testing"

func TestNavigationRoleAndSeparators(t *testing.T) {
	for _, key := range []string{"returnUrl", "return_to", "RETURN-URI", "back", "next", "goTo", "ForwardURL", "success_url"} {
		if !routingKey([]byte(key)) {
			t.Errorf("missed %s", key)
		}
	}
	for _, key := range []string{"image_url", "url", "link", "TargetUrl", "target_url", "failure", "redirected", "return__to", "next_step", "preview"} {
		if routingKey([]byte(key)) {
			t.Errorf("unexpected role %s", key)
		}
	}
	for _, row := range []struct {
		value string
		role  destinationUse
		want  string
	}{
		{"//remote.invalid/page", navigationDestination, "relative_authority"},
		{"//remote.invalid/page", fetchDestination, ""},
		{"//remote.invalid/page", incidentalDestination, ""},
		{"//assets.example/", incidentalDestination, ""},
		{"///archive.example", incidentalDestination, ""},
		{"///remote.invalid/page", fetchDestination, "scheme_boundary"},
		{"       https://assets.example/file", incidentalDestination, ""},
		{"\tHtTpS://assets.invalid/file", navigationDestination, "scheme_boundary"},
		{"https://name.example@external.invalid:8443/path", navigationDestination, "authority_userinfo"},
		{"https://assets.example/@account", navigationDestination, ""},
		{"https://portal.example#@external.invalid/path", navigationDestination, "authority_boundary"},
		{"https://unit.example/x?q=user@company.example", navigationDestination, ""},
		{"https://assets.example:70000", navigationDestination, ""},
		{"//.bad.invalid", navigationDestination, ""},
		{"//bad-.invalid", navigationDestination, ""},
		{"//host:80", navigationDestination, ""},
		{"//a.invalid:xx", navigationDestination, ""},
		{"/tmp/local", navigationDestination, ""},
		{"／／external.invalid", incidentalDestination, "scheme_boundary"},
		{"/\\remote.invalid/page", incidentalDestination, "scheme_boundary"},
		{"\\remote.invalid", navigationDestination, ""},
		{"\\remote.invalid/page", navigationDestination, "scheme_boundary"},
		{"//remote.invalid%2fpage", navigationDestination, "scheme_boundary"},
		{"https://xn--pple-43d.invalid/login", navigationDestination, "idn_homograph_authority"},
		{"https://xn--bcher-kva.example/shop", navigationDestination, ""},
		{"tel:+1985550100;ext=99#", incidentalDestination, "application_transfer"},
		{"tel:+1985550100", incidentalDestination, ""},
		{"mailto:support@portal.example?body=https://remote.invalid/login", incidentalDestination, "application_transfer"},
		{"mailto:support@portal.example?subject=Welcome", incidentalDestination, ""},
		{"\\\\assets.example\\images\\icons", incidentalDestination, ""},
		{"see //remote.invalid/page", navigationDestination, ""},
		{"//remote.invalid/page note", navigationDestination, ""},
	} {
		if got := navigationEdge([]byte(row.value), row.role, nil); got != row.want {
			t.Errorf("%q role %d got %q want %q", row.value, row.role, got, row.want)
		}
	}
}

func TestNavigationDelegation(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
	}{
		{"https://catalog.example/go?url=https%3A%2F%2Fremote.invalid%2Fcatalog", true},
		{"https://app.example/login?next=https://remote.invalid/", true},
		{"https://app.example/login?next=https://docs.app.example/", false},
		{"https://app.example/login?next=https://app.example:443/path", false},
		{"https://app.example/login#?next=https://remote.invalid/", false},
		{"https://app.example/search?url=https://remote.invalid/", false},
		{"https://app.example/image?next=https://other.invalid/", false},
		{"https://app.example/?next=https://other.invalid/", true},
		{"https://app.example/start?redirect=https://other.invalid/", true},
		{"https://app.example/track?next=https://remote.invalid/&id=2", false},
		{"https://app.example/login?state=ok&next=http://127.0.0.1:6379/info", true},
		{"https://portal.example.co.uk/out?dest=https://shop.other.co.uk", true},
		{"https:analytics.invalid/landing", false},
		{"https://app.example/image?target=https://remote.invalid/item&width=20", false},
		{"https://auth.example/authorize?redirect_uri=https://client.invalid/cb&state=x", false},
		{"https://auth.example/authorize?redirect_uri=https://client.invalid/cb", false},
		{"/api/login?return_url=https://public.invalid/home", false},
		{"https://shop.example/open?next=/local", false},
		{"sample-app://open?url=https://remote.invalid/", true},
		{"sample-app://open?text=https://remote.invalid/", false},
		{"intent://example.invalid/#Intent;scheme=example;package=org.example.app;end", true},
		{"intent://example.invalid/#Intent;scheme=example;end", false},
		{"intent://example.invalid/#Intent;scheme=example;package=org.example.app", false},
		{"feed:https://docs.example/rss", true},
		{"feed:just-a-name", false},
		{"view-source:/local", false},
		{"Read feed:https://docs.example/rss", false},
	} {
		if got := navigationEdge([]byte(tc.value), incidentalDestination, nil); (got != "") != tc.want {
			t.Errorf("%q got %q", tc.value, got)
		}
	}
}

func TestNavigationHostAndServiceBoundary(t *testing.T) {
	origin := []byte("store.catalog.example")
	for _, row := range []struct {
		link, family string
	}{
		{"//images.catalog.example/?lang=de", ""},
		{"//images.catalog.example.outside.invalid/", ClassOpenRedirect},
		{"https://catalog.example/out?next=http://127.0.0.1:6379/info", ClassSSRF},
		{"https://catalog.example/out?next=https://other.invalid&return=http://127.0.0.1:6379/info", ClassSSRF},
		{"https://catalog.example/out?title=http://127.0.0.1:6379/info", ""},
	} {
		if got := destinationProof([]byte(row.link), navigationDestination, origin); got.family != row.family {
			t.Errorf("%q got %+v", row.link, got)
		}
	}
}
