package secvec

import "github.com/yaklang/minirehs/ragel"

// A private system filename alone occurs in documentation. Match both
// sides of a configuration directory on the same lane. Lookbehind is
// bounded even in a large document with many candidate filenames.
func registerPrivatePath(b *ragel.Builder, f *payloadFlagIDs) {
	f.maskedSystemPath = b.Flag("masked_system_path")
	hasEtcW2 := b.Flag("private_path_has_etc_w2")
	f.privatePathEtcW2 = hasEtcW2
	const endChars = " \t\r\n?#&;,'\"()<>"
	leaves := [...]string{
		"passwd", "shadow", "gshadow", "hosts", "issue", "hostname",
		"resolv.conf", "fstab", "sudoers", "crontab", "shells", "mtab", "ld.so.conf",
	}

	// Build a pure-C99 case-insensitive DFA matching "etc<sep><leaf>(<end>|EOF)"
	// for width==1 masked config directories. Zero Go OnMatch callbacks ever fire
	// for W1 ("../../etc/passwd", "..\x01/etc/issue", etc.).
	buildEtcLeafDFA := func(d *ragel.ParallelDFABuilder, start ragel.DFAState, sep byte) {
		sE := d.NewState("e")
		sT := d.NewState("t")
		sC := d.NewState("c")
		root := d.NewState("leaf")
		d.OnCaseless(start, 'e', sE)
		d.OnCaseless(sE, 't', sT)
		d.OnCaseless(sT, 'c', sC)
		d.OnByte(sC, sep, root)
		type edgeKey struct {
			st ragel.DFAState
			ch byte
		}
		edges := make(map[edgeKey]ragel.DFAState, 96)
		for _, w := range leaves {
			cur := root
			for i := 0; i < len(w); i++ {
				ch := w[i]
				k := edgeKey{cur, ch}
				nxt, ok := edges[k]
				if !ok {
					nxt = d.NewState("l")
					edges[k] = nxt
					if ch >= 'a' && ch <= 'z' {
						d.OnCaseless(cur, ch, nxt)
					} else {
						d.OnByte(cur, ch, nxt)
					}
				}
				cur = nxt
			}
			d.OnSet(cur, endChars, ragel.DeadDFAState, ragel.EffectSetFlag(f.maskedSystemPath))
			d.OnEOFState(cur, ragel.EffectSetFlag(f.maskedSystemPath))
		}
	}

	etcPreW1SlashDFA := b.DefineParallelDFA("private_path_etc_w1_slash_dfa", false, func(d *ragel.ParallelDFABuilder) {
		buildEtcLeafDFA(d, d.Start(), '/')
	})
	etcPreW1BackDFA := b.DefineParallelDFA("private_path_etc_w1_back_dfa", false, func(d *ragel.ParallelDFABuilder) {
		buildEtcLeafDFA(d, d.Start(), '\\')
	})
	etcPreW1CtrlDFA := b.DefineParallelDFA("private_path_etc_w1_ctrl_dfa", false, func(d *ragel.ParallelDFABuilder) {
		sCtrl := d.NewState("ctrl")
		sSlash := d.NewState("slash")
		sBack := d.NewState("back")
		d.OnRange(d.Start(), 0x00, 0x1f, sCtrl)
		d.OnByte(sCtrl, '/', sSlash)
		d.OnByte(sCtrl, '\\', sBack)
		buildEtcLeafDFA(d, sSlash, '/')
		buildEtcLeafDFA(d, sBack, '\\')
	})
	slashBoundary := ragel.BuildByteSetMask("/\\")
	for _, pfx := range [...]string{"../../", ".?/.?/", "?./?./", "??/??/"} {
		b.RuleRestartDFA(etcPreW1SlashDFA, b.GuardFlagClear(f.maskedSystemPath, b.GuardNotInFence(b.GuardPrevBoundary(slashBoundary, b.Lit(pfx)))))
	}
	for _, pfx := range [...]string{"..\\..\\", ".?\\.?\\", "?.\\?.\\", "??\\??\\"} {
		b.RuleRestartDFA(etcPreW1BackDFA, b.GuardFlagClear(f.maskedSystemPath, b.GuardNotInFence(b.GuardPrevBoundary(slashBoundary, b.Lit(pfx)))))
	}
	var ctrlMask [4]uint64
	ctrlMask[0] = (uint64(1) << 32) - 1
	b.RuleRestartDFA(etcPreW1CtrlDFA, b.GuardFlagClear(f.maskedSystemPath, b.GuardNotInFence(b.GuardNextInSet(ctrlMask, b.Lit("..")))))

	// W2 masked separators (width 2..6): only trigger on genuine maskedSeparator
	// left-side endings (0x2f, 0x5c, %c0%af, %c1%9c, %u002f, %u005c, %u[ef]XXX,
	// or invalid UTF-8 ending in \xaf/\x9c), never on ordinary %2fetc%2f paths.
	const hexChars = "0123456789abcdefABCDEF"
	const etcNextW2Chars = "0%\xc0\xc1\xe0\xf0\xf8\xfc"
	buildEtcW2Countdown := func(d *ragel.ParallelDFABuilder, start ragel.DFAState) {
		sE := d.NewState("e")
		sT := d.NewState("t")
		sC := d.NewState("c")
		sW := d.NewState("w1")
		d.OnCaseless(start, 'e', sE)
		d.OnCaseless(sE, 't', sT)
		d.OnCaseless(sT, 'c', sC)
		d.OnSet(sC, etcNextW2Chars, sW, ragel.EffectSetFlag(hasEtcW2))
		prev := sW
		for step := 2; step <= 18; step++ {
			next := d.NewState("w")
			d.OnAny(prev, next)
			prev = next
		}
		d.OnAny(prev, ragel.DeadDFAState, ragel.EffectClearFlag(hasEtcW2))
	}
	etcPreW2DFA := b.DefineParallelDFA("private_path_etc_w2_dfa", false, func(d *ragel.ParallelDFABuilder) {
		buildEtcW2Countdown(d, d.Start())
	})
	etcPreW2UDFA := b.DefineParallelDFA("private_path_etc_w2_u_dfa", false, func(d *ragel.ParallelDFABuilder) {
		h1 := d.NewState("h1")
		h2 := d.NewState("h2")
		h3 := d.NewState("h3")
		d.OnSet(d.Start(), hexChars, h1)
		d.OnSet(h1, hexChars, h2)
		d.OnSet(h2, hexChars, h3)
		buildEtcW2Countdown(d, h3)
	})
	b.RuleRestartDFA(etcPreW2DFA, b.GuardFlagClear(f.maskedSystemPath, b.GuardNotInFence(ragel.Alt(
		ciLitGroup(b, "0x2f", "0x5c", "%c0%af", "%c0%9c", "%c1%af", "%c1%9c", "%u002f", "%u005c"),
		b.Lit("\xc0\xaf"), b.Lit("\xc1\xaf"), b.Lit("\xc0\x9c"), b.Lit("\xc1\x9c"), b.Lit("\x80\xaf"), b.Lit("\x80\x9c"),
	))))
	b.RuleRestartDFA(etcPreW2UDFA, b.GuardFlagClear(f.maskedSystemPath, b.GuardNotInFence(ciLitGroup(b, "%ue", "%uf"))))

	leaf := ciLitGroup(b, "passwd", "shadow", "gshadow", "hosts", "issue", "hostname",
		"resolv.conf", "fstab", "sudoers", "crontab", "shells", "mtab", "ld.so.conf")
	prevSepW2 := ragel.BuildByteSetMask("0123456789abcdefABCDEF\x9c\xaf")
	end := ragel.BuildByteSetMask(endChars)
	verify := func(c *ragel.ActionCtx) {
		if !c.InCodeFence() && maskedConfigDirectory(c.Lookbehind(20)) {
			c.SetFlag(f.maskedSystemPath)
		}
	}
	b.OnMatch(b.GuardFlagClear(f.maskedSystemPath, b.GuardFlagSet(hasEtcW2, b.GuardNotInFence(b.GuardPrevInSet(prevSepW2, b.GuardNextBoundary(end, leaf))))), verify)
}

func maskedConfigDirectory(s []byte) bool {
	n := len(s)
	for width := 1; width <= 6 && 2*width+3 <= n; width++ {
		i := n - width - 3
		if !httpHasPrefixFold(s[i:], "etc") {
			continue
		}
		left, right := s[i-width:i], s[n-width:]
		if width == 1 {
			if (right[0] != '/' && right[0] != '\\') || left[0] != right[0] {
				continue
			}
			// A control byte inserted between a parent component and
			// a separator is stronger than an ordinary file reference.
			if i >= 4 && s[i-2] < ' ' && s[i-4] == '.' && s[i-3] == '.' {
				return true
			}
			// Repeated two-character parent or wildcard components.
			// Do not promote a single relative directory or query mark.
			if i >= 6 && s[i-4] == left[0] && s[i-6] == s[i-3] && s[i-5] == s[i-2] &&
				(s[i-3] == '.' || s[i-3] == '?') && (s[i-2] == '.' || s[i-2] == '?') &&
				(i == 6 || s[i-7] == '/' || s[i-7] == '\\') {
				return true
			}
			continue
		}
		if httpEqualFold(left, string(right)) && maskedSeparator(right) {
			return true
		}
	}
	return false
}

// Treat repeated noncanonical separators as evidence only. Neither the
// decoder nor the original filename is rewritten for a downstream parser.
func maskedSeparator(s []byte) bool {
	if len(s) < 2 {
		return false
	}
	if len(s) == 4 && s[0] == '0' && asciiLowerLUT[s[1]] == 'x' {
		a, b := unhex(s[2]), unhex(s[3])
		if a < 0 || b < 0 {
			return false
		}
		x := a*16 + b
		return x == '/' || x == '\\'
	}
	// A lossy normalization can remove the anomalous lead byte.
	// Check the paired octets while they still exist on the raw lane.
	if len(s) == 6 && s[0] == '%' && s[3] == '%' {
		var pair [2]byte
		for i := range pair {
			u, v := unhex(s[3*i+1]), unhex(s[3*i+2])
			if u < 0 || v < 0 {
				return false
			}
			pair[i] = byte(16*u + v)
		}
		return maskedSeparator(pair[:])
	}
	if len(s) == 6 && s[0] == '%' && asciiLowerLUT[s[1]] == 'u' {
		x := 0
		for _, c := range s[2:] {
			d := unhex(c)
			if d < 0 {
				return false
			}
			x = x*16 + d
		}
		// Some legacy clients use private-use code points. Their meaning
		// is ambiguous. Require repetition around the same directory.
		return x == '/' || x == '\\' || x >= 0xe000 && x <= 0xf8ff
	}
	// Require an invalid UTF-8 sequence ending in the low six bits
	// of a directory separator. Never treat a valid non-ASCII letter
	// as a separator solely because of its trailing byte.
	if s[len(s)-1] != 0xaf && s[len(s)-1] != 0x9c {
		return false
	}
	switch len(s) {
	case 2:
		return s[0] == 0xc0 || s[0] == 0xc1
	case 3, 4, 5, 6:
		if s[0] != [...]byte{3: 0xe0, 4: 0xf0, 5: 0xf8, 6: 0xfc}[len(s)] {
			return false
		}
		for _, c := range s[1 : len(s)-1] {
			if c != 0x80 {
				return false
			}
		}
		return true
	}
	return false
}
