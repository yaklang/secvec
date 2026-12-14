package secvec

import "github.com/yaklang/minirehs/ragel"

// A click record embeds a percent-encoded query in a cookie pair. The
// inner values are escaped one more time. Validate the original syntax
// (including the depth of each separator), not just the final string.
// This is a strict subset. No scripts, generic calls, arbitrary query
// strings, credentials, duplicate attributes or additional objects.
func (m *docContextModule) linkRecords(b *ragel.Builder) {
	const (
		key    = "%3d%2526c.%2526a.%2526activitymap.%2526page%253d"
		amp    = "%2526"
		eq     = "%253d"
		esc    = "%2525"
		space  = esc + "20"
		slash  = esc + "2f"
		colon  = esc + "3a"
		open   = esc + "28"
		close  = esc + "29"
		semi   = esc + "3b"
		word   = `[a-z0-9_]+(?:-[a-z0-9_]+)*`
		words  = word + "(?:" + space + word + ")*"
		part   = word + `(?:\.` + word + ")*"
		path   = slash + part + "(?:" + slash + part + ")*(?:" + slash + ")?"
		web    = "https?" + colon + slash + slash + word + `(?:\.` + word + ")+(?:" + path + ")?"
		crumb  = word + "(?:" + esc + "27)?" + space + words + space + esc + "3e" + space + words
		page   = "(?:" + words + "|" + crumb + "|" + path + "|" + web + ")"
		kind   = "[012]"
		fields = amp + "link" + eq + words + amp + "region" + eq + word +
			"(?:" + amp + "pageidtype" + eq + kind + ")?" + amp + `\.activitymap` + amp + `\.a` + amp + `\.c`
		source = amp + "pid" + eq + page + "(?:" + amp + "pidt" + eq + kind + ")?"
		target = "javascript" + colon + "(?:" + semi + "|(?:" + space + ")?(?-i:void)" + open + "0" + close + "(?:" + semi + ")?)"
		empty  = "(?-i:functiononclick)" + open + "(?-i:event)" + close + esc + "7b" + target + esc + "7d"
		link   = amp + "oid" + eq + "(?:" + target + "|" + empty + ")" + "(?:" + amp + "oidt" + eq + kind + ")?"
		expr   = "(?i:" + page + fields + source + link + amp + "ot" + eq + "(?:a|button))"
	)
	flag := b.Flag("inert_link_record")
	m.spec.flags.inertLinkRecord = flag
	id, err := b.DefineASCIIDFA("inert_link_record", false, expr, 768, ragel.EffectSetFlag(flag))
	if err != nil {
		panic(err)
	}
	b.OnMatch(b.LitI(key), func(c *ragel.ActionCtx) {
		// Only the report-suite identifier precedes the first pair.
		// Check its bounded lookbehind here, while the lane is live.
		if c.Track() != ragel.TrackRaw || c.MatchStart() < 1 || c.MatchStart() > 64 || c.InCodeFence() {
			return
		}
		for i, ch := range c.Lookbehind(64) {
			if !isASCIIAlphaByte(ch) && (i == 0 || !jsonDigit(ch) && ch != '_' && ch != '-') {
				return
			}
		}
		c.EnterDFA(id)
	})
}
