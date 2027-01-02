//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

const maxPackedRegion = 4 * (maxPendingRaw - 2)

type deferredSketch = ragel.DeferredSketch12

func registerRegionSketch(b *ragel.Builder, s *embedRulesSpec) {
	s.subs.regionGrams = b.RegisterTrackState("region_sketch_keys", true, func() ragel.TrackState { return ragel.NewSketchBuffer12(maxPendingRaw) })
	if g, ok := any(b).(interface {
		SetRegionEOFFilter(func(*ragel.ActionCtx, uint64, uint64) uint64)
	}); ok {
		g.SetRegionEOFFilter(s.regionEOF)
	}
}

func registerRegionEOFGuards(b *ragel.Builder, s *embedRulesSpec) {
	b.SetSubMachineEOFGuard(s.subs.regionGrams, ragel.SubEOFGuard{NeverEOF: true})
	b.SetSubMachineEOFGuard(s.subs.shortShellTail, ragel.SubEOFGuard{
		RequireAnyFlags: []ragel.FlagID{s.flags.shortShellTailCand},
	})
	b.SetSubMachineEOFGuard(s.subs.uriRedir, ragel.SubEOFGuard{
		RequireAnyFlags: []ragel.FlagID{s.flags.urlAuthCue, s.flags.openRedirHint},
	})
	b.SetSubMachineEOFGuard(s.subs.uriAuth, ragel.SubEOFGuard{
		RequireReg:    s.regs.uriAuthorityEnd,
		HasRequireReg: true,
		OrAccessed:    true,
	})
	eofMask := func(bs ...byte) [4]uint64 {
		var m [4]uint64
		for _, c := range bs {
			m[c>>6] |= uint64(1) << (c & 63)
		}
		return m
	}
	eofASCII := func(bs ...byte) [2]uint64 {
		var m [2]uint64
		for _, c := range bs {
			m[c>>6] |= uint64(1) << (c & 63)
		}
		return m
	}
	orMask := func(a, b [4]uint64) [4]uint64 {
		return [4]uint64{a[0] | b[0], a[1] | b[1], a[2] | b[2], a[3] | b[3]}
	}
	var (
		eofDigits     = [4]uint64{uint64(0x3ff) << '0', 0, 0, 0}
		eofASCIIAlpha = [4]uint64{0, (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)), 0, 0}
		eofCtrl0      = [4]uint64{(uint64(1) << 33) - 1, 0, 0, 0} // 0x00..0x20 (<= ' ')
		eofHigh       = [4]uint64{0, 0, ^uint64(0), ^uint64(0)}
		eofNumInit    = eofMask('A', 'a', 'O', 'o', 'D', 'd', 'G', 'g', 'X', 'x')
		eofNumGap     = eofMask(' ', '\t', '\f', '\v')
		eofSQLGap     = eofMask(' ', '\t', '\v', '\f', '\r', '\n')
		eofSQLInit    = eofMask('A', 'a', 'O', 'o', 'X', 'x', 'G', 'g', 'S', 's', 'L', 'l', 'U', 'u')
		eofSQLQuote   = eofMask('\'', '"')
		eofSQLStop    = eofMask('#', '-')
		eofSQLCmp     = eofMask('=', '<', '>')
	)
	const docCandM0 = (1 << ' ') | (1 << '\t') | (1 << '\n') | (1 << '\r') | (1 << '\v') | (1 << '\f') |
		(1 << '\'') | (1 << '"') | (1 << '#') | (1 << '$') | (1 << '%') | (1 << '&') | (1 << '(') |
		(1 << '*') | (1 << '/') | (1 << ':') | (1 << '<') | (1 << '=') | (1 << '>') | (1 << '!')
	const docCandM1 = (1 << ('@' - 64)) | (1 << ('{' - 64)) | (1 << ('^' - 64)) | (1 << ('`' - 64))
	b.SetSubMachineEOFGuard(s.subs.regexDef, ragel.SubEOFGuard{
		RequireByteMask:   maskRegexRuleCand,
		HasByteMask:       true,
		RejectByteMask:    [4]uint64{1, 0, 0, 0},
		HasRejectByteMask: true,
		RequireMinLen:     4,
		SkipTracks:        1 << ragel.TrackBase64,
		OrFlags:           b.AnchorFlagIDs(documentAnchors, uint64(docDelimited|docRule|docAction|docBlock|docKey)),
		Clauses: []ragel.SubEOFClause{
			{ReqAllASCII: eofASCII('\\')},
			{ReqAllASCII: eofASCII('(', '?')},
			{FirstByteMask: eofMask('^'), LastByteMask: eofMask('$')},
			{ReqAllASCII: eofASCII('['), ReqAny: [3][4]uint64{classSyntax}},
			{FirstByteMask: eofMask('/'), ReqAny: [3][4]uint64{slashSyntax}},
			{FirstByteMask: eofMask('#', '-'), ReqAllASCII: eofASCII(':', '/')},
			{FirstByteMask: eofMask('#', '-'), ReqAllASCII: eofASCII(':', '^', '$')},
		},
	})
	b.SetSubMachineEOFGuard(s.subs.configLog, ragel.SubEOFGuard{
		RequireByteMask:   maskCfgLogCand,
		HasByteMask:       true,
		RejectByteMask:    [4]uint64{1, uint64(1) << ('`' - 64), 0, 0},
		HasRejectByteMask: true,
		RejectFirstByte:   '<',
		RequireMinLen:     24,
		SkipTracks:        1 << ragel.TrackBase64,
		OrMinWSRun:        configPendingSpace + 1,
		OrMinLen:          configLogByteLimit + configPendingSpace + 1,
		OrFlags:           b.AnchorFlagIDs(documentAnchors, uint64(docTime|docLevel)),
		Clauses: []ragel.SubEOFClause{
			{ReqAllASCII: eofASCII('\n')},
			{MaxLen: configJSONByteLimit, ReqAllASCII: eofASCII('\\')},
			{AllowAllWS: true},
			{FirstByteMask: eofMask('[')},
			{ReqAllASCII: eofASCII('[', ' ', '-', '/', '"')},
			{
				FirstByteMask: eofMask('1', '2'),
				ReqAllASCII:   eofASCII('-', ':'),
				ReqAny:        [3][4]uint64{eofMask(' ', '=', '[')},
				PosChecks:     [4]ragel.SubEOFPosCheck{{Offset: 4, Byte: '-'}, {Offset: 7, Byte: '-'}, {Offset: 13, Byte: ':'}, {Offset: 16, Byte: ':'}},
				NumPosChecks:  4,
			},
			{
				ReqAllASCII:  eofASCII(' ', ':'),
				PosChecks:    [4]ragel.SubEOFPosCheck{{Offset: 3, Byte: ' '}, {Offset: 6, Byte: ' '}, {Offset: 9, Byte: ':'}, {Offset: 12, Byte: ':'}},
				NumPosChecks: 4,
			},
		},
	})
	b.SetSubMachineEOFGuard(s.subs.docCtx, ragel.SubEOFGuard{
		RequireByteMask:       [4]uint64{docCandM0, docCandM1, ^uint64(0), ^uint64(0)},
		HasByteMask:           true,
		AllowOnDecodedEscape:  true,
		AllowOnDecodedComment: true,
		AllowWrapByte:         '_',
		AllowWrapMinLen:       9,
		RequireMinLen:         3,
		SkipTracks:            1 << ragel.TrackBase64,
		OrAccessed:            true,
		OrActiveChain:         true,
		OrFlags:               []ragel.FlagID{s.flags.hasDotDotSlash, s.flags.annotatedLiterals},
		Clauses: []ragel.SubEOFClause{
			// 1. Header transition
			{MinLen: 5, MaxLen: 512, ReqAny: [3][4]uint64{eofMask('\n', '\r', '\v', '\f', 0xc2, 0xe2), eofMask(':', 'H', 'h')}},
			// 2. Assembly
			{MinLen: 5, MaxLen: 512, ReqAny: [3][4]uint64{eofMask('`', '^')}},
			{MinLen: 5, MaxLen: 512, ReqAny: [3][4]uint64{eofMask('%', '!'), eofMask('&', '(')}},
			{MinLen: 5, MaxLen: 512, ReqAllASCII: eofASCII('$', ':', '{', '}')},
			// 3. Numeric view (3a covered by AllowOnDecodedEscape)
			{MinLen: 7, MaxLen: maxNumericView, RequireNoLeadWS: true, FirstByteMask: orMask(eofDigits, eofMask(0xef)), ReqAny: [3][4]uint64{eofMask(0xa0, 0xe3, 0xef)}},
			// 4. Numeric text
			{MinLen: 6, ReqAllASCII: eofASCII('='), ReqAny: [3][4]uint64{eofDigits, eofNumInit, eofNumGap}},
			{MinLen: 6, MaxLen: maxNumericView, ReqAllASCII: eofASCII('=', '/', '*'), ReqAny: [3][4]uint64{eofDigits, eofNumInit}},
			{MinLen: 6, FirstByteMask: orMask(eofDigits, eofCtrl0), ReqAny: [3][4]uint64{eofNumInit, eofNumGap}},
			{MinLen: 6, RequireLeadWS: true, ReqAny: [3][4]uint64{eofDigits, eofNumInit, eofNumGap}},
			{MinLen: 6, MaxLen: maxNumericView, FirstByteMask: orMask(eofDigits, eofCtrl0), ReqAllASCII: eofASCII('/', '*'), ReqAny: [3][4]uint64{eofNumInit}},
			{MinLen: 6, MaxLen: maxNumericView, RequireLeadWS: true, ReqAllASCII: eofASCII('/', '*'), ReqAny: [3][4]uint64{eofDigits, eofNumInit}},
			// 5. Template scalar
			{MinLen: 5, MaxLen: maxNumericView, FirstByteMask: orMask(eofMask('{', '$', '#', '%', '*', '@', '<', '_'), eofHigh), ReqAny: [3][4]uint64{orMask(eofMask('\r'), eofHigh)}},
			{MinLen: 5, MaxLen: maxNumericView, FirstByteMask: eofMask('{', '$', '#', '%', '*'), LastByteMask: eofMask('}')},
			{MinLen: 5, MaxLen: maxNumericView, FirstByteMask: eofMask('@'), LastByteMask: eofMask('}', ')')},
			{MinLen: 5, MaxLen: maxNumericView, FirstByteMask: eofMask('<'), LastByteMask: eofMask('>')},
			{MinLen: 9, MaxLen: maxNumericView, FirstByteMask: eofMask('_'), LastByteMask: eofMask('_')},
			// 6. SQL fragment
			{MinLen: maxNumericView + 1, MaxLen: 8192, RequireNoLeadWS: true, FirstByteMask: eofASCIIAlpha, ReqAllASCII: eofASCII('='), ReqAny: [3][4]uint64{eofSQLQuote, eofSQLStop}},
			{MaxLen: maxNumericView, RequireNoLeadWS: true, FirstByteMask: orMask(orMask(eofMask('s', 'S', 'u', 'U', 'd', 'D', 'i', 'I', 'o', 'O', 'a', 'A', 'x', 'X', '\'', '"', '\\', '('), eofDigits), eofHigh), ReqAny: [3][4]uint64{eofHigh}},
			{MinLen: 15, MaxLen: maxNumericView, RequireNoLeadWS: true, FirstByteMask: eofMask('s', 'S'), ReqAny: [3][4]uint64{eofSQLGap, eofMask('f', 'F')}},
			{MaxLen: maxNumericView, ReqAny: [3][4]uint64{eofSQLQuote, eofSQLGap, eofSQLCmp}},
			{MaxLen: maxNumericView, RequireNoLeadWS: true, FirstByteMask: orMask(orMask(eofDigits, eofASCIIAlpha), eofMask('\\')), ReqAny: [3][4]uint64{eofSQLQuote, eofSQLStop}},
			{MaxLen: maxNumericView, RequireNoLeadWS: true, FirstByteMask: orMask(eofASCIIAlpha, eofMask('\\')), ReqAllASCII: eofASCII('/', '*'), ReqAny: [3][4]uint64{eofSQLQuote}},
			{MaxLen: maxNumericView, ReqAllASCII: eofASCII(';'), ReqAny: [3][4]uint64{eofSQLQuote, eofSQLStop}},
			{MaxLen: maxNumericView, ReqAllASCII: eofASCII(';', '/', '*'), ReqAny: [3][4]uint64{eofSQLQuote}},
			{MinLen: 7, MaxLen: maxNumericView, RequireNoLeadWS: true, FirstByteMask: orMask(eofMask('u', 'U'), eofDigits), ReqAny: [3][4]uint64{eofMask('\n', '\r')}},
			{MinLen: 7, MaxLen: maxNumericView, RequireNoLeadWS: true, FirstByteMask: orMask(eofMask('u', 'U'), eofDigits), ReqAllASCII: eofASCII('/', '*')},
			{MinLen: 10, MaxLen: maxNumericView, RequireNoLeadWS: true, FirstByteMask: orMask(eofMask('('), eofDigits), ReqAllASCII: eofASCII(';')},
			{MinLen: 7, MaxLen: maxNumericView, RequireNoLeadWS: true, FirstByteMask: orMask(eofMask('\'', '"', '('), eofDigits), ReqAny: [3][4]uint64{eofSQLGap, eofSQLInit}},
			{MinLen: 7, MaxLen: maxNumericView, RequireNoLeadWS: true, FirstByteMask: eofMask('\'', '"'), ReqAllASCII: eofASCII('/', '*'), ReqAny: [3][4]uint64{eofSQLInit}},
			// 7. Standalone markupRegion soundness
			{MinLen: 16, MaxLen: 8192, Tracks: 1 << ragel.TrackRaw, FirstByteMask: eofMask('<'), ReqAllASCII: eofASCII('>'), ReqAny: [3][4]uint64{eofMask('(', '=')}},
			{MinLen: 64, MaxLen: 8192, Tracks: 1 << ragel.TrackRaw, FirstByteMask: eofMask('i', 'e', 'f', 'c'), ReqAllASCII: eofASCII(' ', '[', ']', '=', '(')},
		},
	})
	b.SetSubMachineEOFGuard(s.subs.scalarStream, ragel.SubEOFGuard{
		RequireAnyFlags: []ragel.FlagID{
			s.flags.ssTrigReqRec, s.flags.ssTrigUpload, s.flags.ssTrigJSON,
			s.flags.ssTrigHPP, s.flags.ssTrigDest, s.flags.ssTrigXML, s.flags.ssTrigSQLCase,
			s.flags.ssTrigSettings, s.flags.ssTrigProve, s.flags.urlAuthCue,
		},
		OrActiveChain: true,
		RequireMinLen: 3,
		SkipTracks:    1 << ragel.TrackBase64,
	})
	b.SetSubMachineEOFGuard(s.subs.scalarProveRare, ragel.SubEOFGuard{
		RequireByteMask:      [4]uint64{scalarRareM0, scalarRareM1, ^uint64(0), ^uint64(0)},
		HasByteMask:          true,
		AllowOnDecodedEscape: true,
		RequireMinLen:        3,
		SkipTracks:           1 << ragel.TrackBase64,
	})
	b.SetSubMachineEOFGuard(s.subs.scalarDecodedProve, ragel.SubEOFGuard{
		RequireByteMask:      [4]uint64{scalarDecM0, scalarDecM1, ^uint64(0), ^uint64(0)},
		HasByteMask:          true,
		AllowOnDecodedEscape: true,
		RequireMinLen:        3,
		SkipTracks:           (1 << ragel.TrackRaw) | (1 << ragel.TrackBase64),
	})
	const (
		b64ProveSyntaxM0 = (1 << '<') | (1 << '>') | (1 << '\'') | (1 << ';') | (1 << '&') | (1 << '$') |
			(1 << '(') | (1 << ')') | (1 << '%') | (1 << '#') | (1 << '!') | (1 << '*') | (1 << '=') |
			(1 << '/') | (1 << '\n') | (1 << '\r') | (1 << '\t') | (1 << ' ')
		b64ProveSyntaxM1 = (1 << ('\\' - 64)) | (1 << ('`' - 64)) | (1 << ('|' - 64)) | (1 << ('@' - 64)) |
			(1 << ('^' - 64)) | (1 << ('~' - 64))
		b64ProveSubM0 = (uint64(0x3ff) << '0') | (1 << '+') | (1 << '/') | (1 << '-') | (1 << '=')
		b64ProveSubM1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
		b64ProveHexM0 = uint64(0x3ff) << '0'
		b64ProveHexM1 = (uint64(0x3f) << ('A' - 64)) | (uint64(0x3f) << ('a' - 64))
	)
	b.SetSubMachineEOFGuard(s.subs.scalarBase64Prove, ragel.SubEOFGuard{
		RequireMinLen: 3,
		RequireMaxLen: maxProofBytes,
		SkipTracks:    (1 << ragel.TrackRaw) | (1 << ragel.TrackDecoded),
		OrActiveChain: true,
		OrFlags: []ragel.FlagID{
			s.flags.httpExecutable,
			s.flags.hardSQLCore, s.flags.hardSQLConfirm, s.flags.hardXSS,
			s.flags.hardCmdUnix, s.flags.hardCmdWin, s.flags.hardXXE,
			s.flags.hardDeserPHPPy, s.flags.javaDeserTok,
			s.flags.hardFastjsonType, s.flags.hardFastjsonPkg,
			s.flags.tmplDelims, s.flags.phpOpenTag, s.flags.erbOpenTag,
			s.flags.sstiDoubleBraceGadget, s.flags.hardSSTIStandalone,
			s.flags.oastCanaryHost, s.flags.highRiskSSRF,
			s.flags.uriSchemeHTTP, s.flags.uriSchemeStd6, s.flags.urlAuthCue,
			s.flags.midSlashDotDot, s.flags.trailingDotDot,
			s.flags.sensFileAnyHit, s.flags.highRiskFile,
			s.flags.pipeCommand, s.flags.shellDelay,
			s.flags.sqlSleepCall, s.flags.sqlDDLOrWaitfor, s.flags.encodedPredicate,
			s.flags.classicalObject, s.flags.classicalExpr, s.flags.classicalMarkup,
			s.flags.classicalAuthority, s.flags.classicalEncoded, s.flags.hexMagicLead,
			s.flags.nosqlActivePunct,
		},
		OrSubsets: [2]ragel.SubEOFSubsetGuard{
			{
				Enabled:  true,
				ByteMask: [4]uint64{b64ProveSubM0, b64ProveSubM1, 0, 0},
				MinLen:   8,
				MaxLen:   384,
				Tracks:   1 << ragel.TrackBase64,
			},
			{
				Enabled:    true,
				ByteMask:   [4]uint64{b64ProveHexM0, b64ProveHexM1, 0, 0},
				MinLen:     6,
				MaxLen:     384,
				Tracks:     1 << ragel.TrackBase64,
				LenModMask: 1,
			},
		},
		Clauses: []ragel.SubEOFClause{
			{ReqAny: [3][4]uint64{{b64ProveSyntaxM0, b64ProveSyntaxM1, 0, 0}}},
			{ReqAllASCII: eofASCII('{', '}')},
			{MinLen: 14, ReqAllASCII: eofASCII('"')},
			{ReqAllASCII: eofASCII(':')},
			{ReqAllASCII: eofASCII('_')},
		},
	})
	b.SetSubMachineEOFGuard(s.subs.morphemeIsland, ragel.SubEOFGuard{
		RequireByteMask: [4]uint64{morphemeGuardM0, morphemeGuardM1, ^uint64(0), ^uint64(0)},
		HasByteMask:     true,
		OrActiveChain:   true,
		RequireMinLen:   3,
		RequireMaxLen:   4096,
		SkipTracks:      (1 << ragel.TrackDecoded) | (1 << ragel.TrackBase64),
		PostDecodeEOF:   true,
	})
	registerStructColdEOFGuards(b, s)
}

// These observers depend only on events committed before sub-machine
// finalization. An earlier OnEOF never creates the redirect cues or opens a
// document window. Leave every other observer in its original order.
func (s *embedRulesSpec) regionEOF(ctx *ragel.ActionCtx, entered, accessed uint64) uint64 {
	// The gram receiver has no EOF work. Document windows can only be
	// opened by actions that looked up the state on this track.
	entered &^= 1 << s.subs.regionGrams
	if entered == 0 {
		return 0
	}
	docBit := (uint64(1) << s.subs.docCtx) &^ accessed
	docMask := (uint64(1) << s.subs.regexDef) | (uint64(1) << s.subs.configLog)
	if entered&(docBit|docMask) != 0 {
		tr := ctx.Track()
		st := ctx.Stats()
		if entered&docBit != 0 {
			n := ctx.TrackLen()
			if n < 3 || tr == ragel.TrackBase64 {
				entered &^= docBit
			} else {
				m := &st.RawByteMask
				if tr == ragel.TrackDecoded {
					m = &st.NormByteMask
				}
				const docCandM0 = (1 << ' ') | (1 << '\t') | (1 << '\n') | (1 << '\r') | (1 << '\v') | (1 << '\f') |
					(1 << '\'') | (1 << '"') | (1 << '#') | (1 << '$') | (1 << '%') | (1 << '&') | (1 << '(') |
					(1 << '*') | (1 << '/') | (1 << ':') | (1 << '<') | (1 << '=') | (1 << '>') | (1 << '!')
				const docCandM1 = (1 << ('@' - 64)) | (1 << ('{' - 64)) | (1 << ('^' - 64)) | (1 << ('`' - 64))
				mayDoc := (m[0]&docCandM0) != 0 || (m[1]&docCandM1) != 0 || (m[2]|m[3]) != 0 ||
					(tr == ragel.TrackDecoded && (st.HexUniEsc != 0 || st.EvasionUnicodeHits != 0)) ||
					(n >= 9 && n <= maxNumericView && m[1]&(1<<('_'-64)) != 0 &&
						((tr == ragel.TrackRaw && st.RawTrim.FirstByte == '_' && st.RawTrim.LastByte == '_') ||
							(tr == ragel.TrackDecoded && st.NormTrim.FirstByte == '_' && st.NormTrim.LastByte == '_')))
				if !mayDoc {
					entered &^= docBit
				} else {
					needTagSpan := false
					if tr == ragel.TrackRaw && m[0]&(1<<'>') != 0 {
						_, _, ok1 := ctx.UnfencedSpan(s.ids.xssDangerTagSink)
						_, _, ok2 := ctx.UnfencedSpan(s.ids.xssBreakoutTag)
						needTagSpan = ok1 || ok2
					}
					needDotDot := ctx.HasFlag(s.flags.hasDotDotSlash) && !ctx.HasFlag(s.flags.relPathInvalid)
					if !needTagSpan && !needDotDot && !docCandidateAny(ctx, tr, n, st, m, s.flags.sqlQuotedNameSOI) {
						entered &^= docBit
					}
				}
			}
		}
		// Gate EOF-only regexDef and configLog observers strictly in O(1)
		// before Minirehs invokes Go OnEOF.
		if entered&docMask != 0 {
			if tr != ragel.TrackRaw && tr != ragel.TrackDecoded {
				entered &^= docMask
			} else {
				dec := tr == ragel.TrackDecoded
				n := st.BytesTotal
				trim, mask := &st.RawTrim, &st.RawByteMask
				if dec {
					if !st.HasDecoded || st.NormLen == 0 {
						entered &^= docMask
					} else {
						n = st.NormLen
						trim, mask = &st.NormTrim, &st.NormByteMask
					}
				}
				if entered&docMask != 0 && mask[0]|mask[1]|mask[2]|mask[3] != 0 {
					hasNUL := mask[0]&1 != 0
					if entered&(1<<s.subs.regexDef) != 0 {
						if n < 4 || hasNUL || !documentChars(mask, &maskRegexRuleCand) {
							entered &^= 1 << s.subs.regexDef
						} else if need := regexDemand(n, trim, mask, mask); need == 0 || (need != docLex && !need.atOriginCtx(ctx, trim.FirstNonWS)) {
							entered &^= 1 << s.subs.regexDef
						}
					}
					if entered&(1<<s.subs.configLog) != 0 {
						keepLog := false
						if n >= 24 && !hasNUL && documentChars(mask, &maskCfgLogCand) {
							_, keepLog = trackLogSubscribers(ctx, st, dec, ctx.Flag(s.flags.logEscapedSpace))
						}
						if !keepLog {
							entered &^= 1 << s.subs.configLog
						}
					}
				}
			}
		}
	}
	// A first separator can be in the register with no callback. Later
	// separators and the callback-only implementation access the state.
	if entered&(1<<s.subs.uriAuth) != 0 && ctx.Reg(s.regs.uriAuthorityEnd) == 0 && accessed&(1<<s.subs.uriAuth) == 0 {
		entered &^= 1 << s.subs.uriAuth
	}
	if entered&(1<<s.subs.uriRedir) != 0 && !ctx.Flag(s.flags.urlAuthCue) && !ctx.Flag(s.flags.openRedirHint) {
		entered &^= 1 << s.subs.uriRedir
	}
	// Clean leading HTTP/HTTPS URL closure: when a single leading http:// or
	// https:// authority has no risk lead, no local/reserved host, no whitespace
	// or dangerous punctuation, and no path-traversal/redirect consumer, both
	// uriAuth and uriRedir are provably no-ops on all registers and active flags.
	if entered&((1<<s.subs.uriAuth)|(1<<s.subs.uriRedir)) != 0 && ctx.Track() == ragel.TrackRaw &&
		accessed&(1<<s.subs.uriAuth) == 0 &&
		ctx.Reg(s.regs.uriAuthorityCount) == 1 &&
		ctx.Flag(s.flags.uriSchemeHTTP) &&
		ctx.Flag(s.flags.urlAuthCue) &&
		!ctx.Flag(s.flags.authRiskLead) &&
		!ctx.Flag(s.flags.openRedirHint) &&
		!ctx.Flag(s.flags.redirQueryProto) &&
		!ctx.Flag(s.flags.redirEndpointCue) &&
		!ctx.Flag(s.flags.docConfigSlug) &&
		!ctx.Flag(s.flags.midSlashDotDot) &&
		!ctx.Flag(s.flags.trailingDotDot) &&
		!ctx.Flag(s.flags.ssTrigSettings) &&
		!ctx.Flag(s.flags.ssTrigReqRec) &&
		!ctx.Flag(s.flags.ssTrigUpload) &&
		!ctx.Flag(s.flags.ssTrigHPP) &&
		!ctx.HasAnyChain() {
		first := ctx.Reg(s.regs.uriAuthorityEnd)
		st := ctx.Stats()
		m := &st.RawByteMask
		const forbid0 = (1 << ' ') | (1 << '\t') | (1 << '\n') | (1 << '\r') | (1 << '\v') | (1 << '\f') | (1 << '<') | (1 << '>') | (1 << '#') | (1 << '%')
		const forbid1 = (1 << ('@' - 64)) | (1 << ('\\' - 64)) | (1 << ('[' - 64))
		if (first == 7 || first == 8) && st.RawTrim.LeadWS == 0 && st.RawTrim.TrailWS == 0 &&
			(m[2]|m[3]) == 0 && (m[0]&forbid0) == 0 && (m[1]&forbid1) == 0 {
			if terms, ok := ctx.Scratch().ObservedMask(ragel.TrackRaw, projectionDocumentTerms.LiteralMask); ok &&
				terms[0]&(projectionAuthHost|projectionAuthResExtra) == 0 {
				entered &^= (1 << s.subs.uriAuth) | (1 << s.subs.uriRedir)
			}
		}
	}
	// Short shell tail only runs when the pure-C99 escaped-newline suffix DFA accepted.
	if entered&(1<<s.subs.shortShellTail) != 0 && !ctx.HasFlag(s.flags.shortShellTailCand) {
		entered &^= 1 << s.subs.shortShellTail
	}
	// O(1) gating for scalarStream and scalarProveRare without dry-run double execution.
	if entered&(1<<s.subs.scalarStream) != 0 {
		n := ctx.TrackLen()
		if ctx.Track() == ragel.TrackBase64 || n < 3 || n > 16384 {
			entered &^= 1 << s.subs.scalarStream
		} else {
			// Skip scalarStream on pure-hostname [A-Za-z0-9.-] fields whose sole cue is ssTrigDest
			// (e.g., Host: *.example.com); neither destinationProof, externalDestDomainInfo, nor
			// proveScalarFull can match a bare hostname without ':', '/', '%', '\', quotes, or spaces.
			st := ctx.Stats()
			mask := &st.RawByteMask
			if ctx.Track() == ragel.TrackDecoded {
				mask = &st.NormByteMask
			}
			const hostM0 = (uint64(0x3ff) << '0') | (1 << '-') | (1 << '.')
			const hostM1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64))
			f := &s.flags
			if (mask[0]&^hostM0)|(mask[1]&^hostM1)|mask[2]|mask[3] == 0 &&
				ctx.Flag(f.ssTrigDest) && !ctx.Flag(f.urlAuthCue) && !ctx.Flag(f.ssTrigProve) &&
				!ctx.Flag(f.ssTrigXML) && !ctx.Flag(f.ssTrigReqRec) && !ctx.Flag(f.ssTrigUpload) &&
				!ctx.Flag(f.ssTrigJSON) && !ctx.Flag(f.ssTrigHPP) && !ctx.Flag(f.ssTrigSQLCase) &&
				!ctx.Flag(f.ssTrigSettings) && !ctx.Flag(f.tmplDelims) && !ctx.Flag(f.erbOpenTag) &&
				!ctx.HasActiveChain() {
				entered &^= 1 << s.subs.scalarStream
			} else {
				// scalarStream is a strict superset of scalarProveRare and scalarDecodedProve on <=maxProofBytes;
				// clear them so proveScalarFull never runs twice on the same track.
				entered &^= (1 << s.subs.scalarProveRare) | (1 << s.subs.scalarDecodedProve)
			}
		}
	}
	if entered&(1<<s.subs.scalarProveRare) != 0 {
		n := ctx.TrackLen()
		st := ctx.Stats()
		if ctx.Track() == ragel.TrackBase64 || n < 3 || n > maxProofBytes || st.HasFences {
			entered &^= 1 << s.subs.scalarProveRare
		} else {
			mask := &st.RawByteMask
			if ctx.Track() == ragel.TrackDecoded {
				mask = &st.NormByteMask
			}
			if !scalarRareByteMask(mask) && !(ctx.Track() == ragel.TrackDecoded && (st.HexUniEsc != 0 || st.EvasionUnicodeHits != 0)) {
				entered &^= 1 << s.subs.scalarProveRare
			} else {
				entered &^= 1 << s.subs.scalarDecodedProve
			}
		}
	}
	if entered&(1<<s.subs.scalarDecodedProve) != 0 {
		n := ctx.TrackLen()
		st := ctx.Stats()
		if ctx.Track() != ragel.TrackDecoded || n < 3 || n > maxProofBytes || st.HasFences ||
			(!scalarDecByteMask(&st.NormByteMask) && st.HexUniEsc == 0 && st.EvasionUnicodeHits == 0) ||
			(ctx.Flag(s.flags.uriSchemeHTTP) && !scalarDecCoreByteMask(&st.NormByteMask) && st.HexUniEsc == 0 && st.EvasionUnicodeHits == 0) {
			entered &^= 1 << s.subs.scalarDecodedProve
		}
	}
	if entered&(1<<s.subs.scalarBase64Prove) != 0 {
		n := ctx.TrackLen()
		st := ctx.Stats()
		if ctx.Track() != ragel.TrackBase64 || n < 3 || n > maxProofBytes || st.HasFences || st.BytesTotal > 6144 {
			entered &^= 1 << s.subs.scalarBase64Prove
		}
	}
	if entered&(1<<s.subs.structCold) != 0 {
		tr := ctx.Track()
		n := ctx.TrackLen()
		st := ctx.Stats()
		m := &st.RawByteMask
		if tr == ragel.TrackDecoded {
			m = &st.NormByteMask
		}
		if !structColdCandidate(ctx, s, tr, n, st, m) {
			entered &^= 1 << s.subs.structCold
		}
	}
	if entered&(1<<s.subs.wireB64Cold) != 0 {
		tr := ctx.Track()
		n := ctx.TrackLen()
		st := ctx.Stats()
		m := &st.RawByteMask
		if tr == ragel.TrackDecoded {
			m = &st.NormByteMask
		}
		if entered&(1<<s.subs.structCold) != 0 || !structColdCandidate(ctx, s, tr, n, st, m) {
			entered &^= 1 << s.subs.wireB64Cold
		}
	}
	if entered&(1<<s.subs.morphemeIsland) != 0 {
		n := ctx.TrackLen()
		st := ctx.Stats()
		f := &s.flags
		sc := ctx.Scratch()
		hasHardProof := func(tr ragel.TrackKind) bool {
			if sc.TrackReg(tr, s.regs.scalarProofBehavior) != 0 {
				return true
			}
			if sc.TrackHasFlag(tr, f.hardSQLCore) || sc.TrackHasFlag(tr, f.hardXSS) ||
				sc.TrackHasFlag(tr, f.hardCmdUnix) || sc.TrackHasFlag(tr, f.hardCmdWin) ||
				sc.TrackHasFlag(tr, f.hardXXE) || sc.TrackHasFlag(tr, f.hardFastjsonType) ||
				sc.TrackHasFlag(tr, f.hardSQLUnionNull) || sc.TrackHasFlag(tr, f.hardSQLStandalone) {
				return true
			}
			if sc.TrackActiveChainWords(tr) != [ragel.DirtyChainWords]uint64{} {
				ids := &s.ids
				return sc.TrackUnfencedHits(tr, ids.sqlUnionCore) > 0 ||
					sc.TrackUnfencedHits(tr, ids.sqlUnionFrom) > 0 ||
					sc.TrackUnfencedHits(tr, ids.sqlStackedDML) > 0 ||
					sc.TrackUnfencedHits(tr, ids.sqlTimeDirect) > 0 ||
					sc.TrackUnfencedHits(tr, ids.xssBreakoutTag) > 0 ||
					sc.TrackUnfencedHits(tr, ids.xssScriptOpen) > 0 ||
					sc.TrackUnfencedHits(tr, ids.xssDangerTagSink) > 0 ||
					sc.TrackUnfencedHits(tr, ids.xssEventAttr) > 0 ||
					sc.TrackUnfencedHits(tr, ids.xssPseudoProto) > 0 ||
					sc.TrackUnfencedHits(tr, ids.pathDotDotMulti) > 0 ||
					sc.TrackUnfencedHits(tr, ids.jndiLookup) > 0 ||
					sc.TrackUnfencedHits(tr, ids.xxeEntitySys) > 0 ||
					sc.TrackUnfencedHits(tr, ids.xxePHPFilter) > 0 ||
					sc.TrackUnfencedHits(tr, ids.webshellPHP) > 0
			}
			return false
		}
		alreadyExploit := hasHardProof(ragel.TrackRaw) || (st.HasDecoded && hasHardProof(ragel.TrackDecoded))
		if ctx.Track() != ragel.TrackRaw || n < 3 || n > 4096 || st.HasFences ||
			alreadyExploit ||
			!morphemeL0Candidate(n, &st.RawTrim, &st.RawByteMask, st.Spaces) ||
			(!morphemeGateAny(ctx, s, n, st) && !ctx.Flag(f.ssTrigUpload) && !(ctx.Flag(f.systemdBad) && st.RawByteMask[0]&(1<<'&') != 0)) {
			entered &^= 1 << s.subs.morphemeIsland
		} else if (ctx.Flag(s.flags.uriSchemeHTTP) || (st.HasDecoded && st.SingleLayerURL && (st.RawTrim.FirstByte|0x20 == 'h') && (st.NormTrim.FirstByte|0x20 == 'h') && sc.TrackHasFlag(ragel.TrackDecoded, s.flags.uriSchemeHTTP))) &&
			!ctx.HasAnyChain() && (!st.HasDecoded || sc.TrackActiveChainWords(ragel.TrackDecoded) == [ragel.DirtyChainWords]uint64{}) &&
			!ctx.Flag(s.flags.midSlashDotDot) && !ctx.Flag(s.flags.trailingDotDot) &&
			(!st.HasDecoded || (!sc.TrackHasFlag(ragel.TrackDecoded, s.flags.midSlashDotDot) && !sc.TrackHasFlag(ragel.TrackDecoded, s.flags.trailingDotDot))) &&
			st.RawTrim.LeadWS == 0 && st.RawTrim.TrailWS == 0 && !bindingShape(st) {
			comb0 := st.RawByteMask[0] | st.NormByteMask[0]
			comb1 := st.RawByteMask[1] | st.NormByteMask[1]
			const urlBad0 = (uint64(1)<<32 - 1) | (1 << ' ') | (1 << '\'') | (1 << '"') |
				(1 << '<') | (1 << '>') | (1 << '$') | (1 << ';') |
				(1 << '(') | (1 << ')') | (1 << '*') | (1 << '!')
			const urlBad1 = morphemeGuardM1
			if comb0&urlBad0 == 0 && comb1&urlBad1 == 0 &&
				st.EvasionUnicodeHits == 0 && st.LatinFoldHits == 0 && st.NullBytes == 0 &&
				st.ValidUTF8 && (!st.HasDecoded || st.NormValidUTF8) {
				entered &^= 1 << s.subs.morphemeIsland
			}
		}
	}
	return entered
}

// docCandidateAny evaluates all six docCtx EOF candidate predicates using a
// single fetch of TrackTrimStats and byte mask, avoiding redundant ActionCtx
// lookups and TrimEdgeBytes byte loops on clean ASCII fields.
func docCandidateAny(ctx *ragel.ActionCtx, tr ragel.TrackKind, n int, st *ragel.StreamStats, m *[4]uint64, quotedNameSOI ragel.FlagID) bool {
	var t ragel.TrackTrimStats
	var hasEnv bool
	if tr == ragel.TrackRaw && st.BytesTotal == n {
		t, hasEnv = st.RawTrim, true
	} else if tr == ragel.TrackDecoded && st.HasDecoded && st.NormLen == n {
		t, hasEnv = st.NormTrim, true
	}
	valid := hasEnv && t.TrimLen > 0 && t.FirstNonWS == t.LeadWS && t.LeadWS >= 0 && t.LastNonWS == n-1-t.TrailWS && t.TrailWS >= 0 && t.LastNonWS+1-t.FirstNonWS == t.TrimLen

	// 1. headerTransitionCandidate (cheapest: requires newline or UTF-8 line break)
	if n >= 5 && n <= 512 &&
		(m[0]&(1<<'\n'|1<<'\r'|1<<'\v'|1<<'\f') != 0 || m[3]&(1<<(0xc2&63)|1<<(0xe2&63)) != 0) &&
		(m[0]&(1<<':') != 0 || m[1]&(1<<('H'-64)|1<<('h'-64)) != 0) {
		return true
	}
	// 2. assemblyCandidate (cheapest: 1 bitmask check)
	if n >= 5 && n <= 512 &&
		(m[1]&(1<<(0x60&63)|1<<('^'&63)) != 0 ||
			m[0]&(1<<'%'|1<<'!') != 0 && m[0]&(1<<'&'|1<<'(') != 0 ||
			m[0]&(1<<'$'|1<<':') == 1<<'$'|1<<':' && m[1]&(1<<('{'&63)|1<<('}'&63)) == 1<<('{'&63)|1<<('}'&63)) {
		return true
	}
	// 3. numericViewCandidate
	if n >= 7 && n <= maxNumericView && valid && t.LeadWS == 0 {
		p0 := t.FirstByte
		if tr == ragel.TrackDecoded && st.HexUniEsc != 0 && jsonDigit(p0) {
			return true
		}
		if (p0 == 0xef || jsonDigit(p0)) &&
			(m[3]&(1<<(0xef-192)|1<<(0xe3-192)) != 0 || m[2]&(1<<(0xa0-128)) != 0) {
			return true
		}
	}
	// 4. numericTextCandidate
	if n >= 6 && m[0]&(1023<<'0') != 0 {
		const gap = 1<<' ' | 1<<'\t' | 1<<'\f' | 1<<'\v'
		const initial = 1<<('A'-64) | 1<<('O'-64) | 1<<('D'-64) | 1<<('G'-64) | 1<<('X'-64)
		const comment = 1<<'/' | 1<<'*'
		if m[1]&(initial|initial<<32) != 0 &&
			(m[0]&gap != 0 || n <= maxNumericView && m[0]&comment == comment) &&
			(m[0]&(1<<'=') != 0 || !valid || t.LeadWS > 0 || jsonDigit(t.FirstByte) || t.FirstByte <= ' ') {
			return true
		}
	}
	// 5. templateScalarCandidate (pre-gated by TrackTrimStats before scanning trackBuf)
	if n >= 5 && n <= maxNumericView {
		needEdge := !valid
		if valid && t.TrimLen >= 5 {
			b0 := t.FirstByte
			if (m[2]|m[3]) != 0 || m[0]&(1<<'\r') != 0 {
				if b0 >= 0x80 || b0 == '{' || b0 == '$' || b0 == '#' || b0 == '%' || b0 == '*' || b0 == '@' || b0 == '<' || b0 == '_' {
					return true
				}
			} else {
				switch b0 {
				case '{', '$', '#', '%', '*':
					needEdge = t.LastByte == '}'
				case '@':
					needEdge = t.LastByte == '}' || t.LastByte == ')'
				case '<':
					needEdge = t.LastByte == '>'
				case '_':
					needEdge = t.TrimLen >= 9 && t.LastByte == '_'
				}
			}
		}
		if needEdge && templateScalarCandidate(ctx) {
			return true
		}
	}
	// 6. sqlFragmentCandidate
	return sqlFragmentCandidateEnv(ctx, tr, n, st, t, m, valid, quotedNameSOI)
}

// These observers have idempotent, local resets. They cannot change
// between resets without a callback or an explicit state lookup.
func (*uriAuthTrackState) ReuseUnchangedRegionReset() bool        { return true }
func (*uriRedirTrackState) ReuseUnchangedRegionReset() bool       { return true }
func (*docContextTrackState) ReuseUnchangedRegionReset() bool     { return true }
func (*shortShellTailTrackState) ReuseUnchangedRegionReset() bool { return true }
