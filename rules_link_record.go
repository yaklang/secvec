package secvec

import "github.com/yaklang/minirehs/ragel"

// Offsets only, within the raw cookie. The original and repeated title
// must have the same bytes, even when normalization would fold them.
type clickSpans struct{ page, link, pid uint16 }

const clickLimit = 2048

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
		plain  = "(?i:" + words + fields + amp + "pid" + eq + words + "(?:" + amp + "pidt" + eq + kind + ")?" +
			amp + "oid" + eq + target + amp + "ot" + eq + "(?:a|button))"
	)
	flag := b.Flag("inert_link_record")
	m.spec.flags.inertLinkRecord = flag
	id, err := b.DefineASCIIDFA("inert_link_record", false, expr, 768, ragel.EffectSetFlag(flag))
	if err != nil {
		panic(err)
	}
	caption := b.Flag("caption_record")
	m.spec.flags.captionRecord = caption
	labels, err := b.DefineASCIIDFA("caption_record", false, plain, 512, ragel.EffectSetFlag(caption))
	if err != nil {
		panic(err)
	}
	b.OnMatch(b.GuardTrack(ragel.TrackMaskRaw, b.GuardNotInFence(b.GuardOffsetBelow(65, b.LitI(key)))), func(c *ragel.ActionCtx) {
		// Only the report-suite identifier precedes the first pair.
		// Check its bounded lookbehind here, while the lane is live.
		if c.MatchStart() < 1 || c.MatchStart() > 64 {
			return
		}
		for i, ch := range c.Lookbehind(64) {
			if !isASCIIAlphaByte(ch) && (i == 0 || !jsonDigit(ch) && ch != '_' && ch != '-') {
				return
			}
		}
		c.EnterDFA(id)
		c.EnterDFA(labels)
		if matchClickPagePID(c.Lookahead(clickLimit+264), c.MatchEnd()) {
			dc := c.TrackState(m.spec.subs.docCtx).(*docContextTrackState)
			dc.clickVerified = true
		}
	})
}

func indexFoldASCIILit(b []byte, lit string) int {
	m := len(lit)
	if m == 0 || len(b) < m {
		return -1
	}
	lim := len(b) - m
	c0 := lit[0]
	for i := 0; i <= lim; i++ {
		if asciiLowerLUT[b[i]] != c0 {
			continue
		}
		j := 1
		for j < m && asciiLowerLUT[b[i+j]] == lit[j] {
			j++
		}
		if j == m {
			return i
		}
	}
	return -1
}

// matchClickPagePID verifies in one bounded lookahead (<= clickLimit+264 bytes)
// that the exact page token before "%2526link%253d" equals the pid token after
// "%2526pid%253d" and is immediately followed by "%2526".
func matchClickPagePID(la []byte, pageStart int) bool {
	const (
		linkMark = "%2526link%253d"
		pidMark  = "%2526pid%253d"
		ampMark  = "%2526"
	)
	linkCap := len(la)
	if lim := clickLimit - pageStart; lim < linkCap {
		linkCap = lim
	}
	if linkCap < len(linkMark)+1 {
		return false
	}
	searchLen := 256 + len(linkMark)
	if searchLen > linkCap {
		searchLen = linkCap
	}
	linkAt := indexFoldASCIILit(la[:searchLen], linkMark)
	if linkAt <= 0 || linkAt > 256 {
		return false
	}
	page := la[:linkAt]
	restStart := linkAt + len(linkMark)
	if restStart >= linkCap {
		return false
	}
	pidRel := indexFoldASCIILit(la[restStart:linkCap], pidMark)
	if pidRel < 0 {
		return false
	}
	pidValAt := restStart + pidRel + len(pidMark)
	if pidValAt+len(page)+len(ampMark) > len(la) {
		return false
	}
	for i := 0; i < len(page); i++ {
		if la[pidValAt+i] != page[i] {
			return false
		}
	}
	tail := la[pidValAt+len(page):]
	for i := 0; i < len(ampMark); i++ {
		if asciiLowerLUT[tail[i]] != ampMark[i] {
			return false
		}
	}
	return true
}
