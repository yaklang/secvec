package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

const maxMarkupRegion = 8192

const (
	mcViewTag uint64 = 1 << iota
	mcViewDirL
	mcViewDirR
	mcViewBlocked
	mcScriptTag
	mcExport
	mcDefault
	mcConst
	mcAwait
	mcPromise
	mcAll
	mcThis
	mcReturn
	mcFunction
	mcUseState
	mcFetch
	mcThen
	mcJSON
	mcMap
	mcRawSinkAttr
	mcRawSinkProp
)

const (
	mfSanitizer uint64 = 1 << iota
	mfWindow
	mfDocument
	mfLocation
	mfGlobalRecv
	mfMsgAttr
	mfAddListener
	mfMsgEvent
	mfData
	mfFunction
	mfConst
	mfNew
	mfLocProp
	mfDocProp
	mfName
	mfBody
	mfInnerText
	mfStorage
	mfGetItem
	mfSearchParams
	mfURLSearch
	mfGet
	mfSearch
	mfURL
	mfSinkProp
	mfHref
	mfNavMethod
	mfDomWrite
	mfEvalFn
	mfPostMsg
	mfSelector
	mfInsertMethod
	mfHTMLMethod
	mfAdjHTML
	mfFetch
	mfActionCall
	mfEvalInterp
	mfDynCtor
	mfInputName
	mfMsgURLKey
)

var secVecMarkupRegionPlan = compileSecVecMarkupRegionPlan()

func compileSecVecMarkupRegionPlan() *ragel.MarkupRegionPlan {
	unitLex, _ := fieldplan.UnitClassifiers()
	loadErrTags := []string{"svg", "body", "img", "iframe", "audio", "video", "source"}
	focusTags := []string{"input", "textarea", "button", "select"}

	compWords, err := ragel.CompileASCIIClassifier([]string{
		"template",                 // mcViewTag
		"v",                        // mcViewDirL
		"html",                     // mcViewDirR
		"code|pre|template|textarea", // mcViewBlocked
		"script",                   // mcScriptTag
		"export",                   // mcExport
		"default",                  // mcDefault
		"const",                    // mcConst
		"await",                    // mcAwait
		"Promise",                  // mcPromise
		"all",                      // mcAll
		"this",                     // mcThis
		"return",                   // mcReturn
		"function",                 // mcFunction
		"useState",                 // mcUseState
		"fetch",                    // mcFetch
		"then",                     // mcThen
		"json",                     // mcJSON
		"map",                      // mcMap
		"dangerouslySetInnerHTML",  // mcRawSinkAttr
		"__html",                   // mcRawSinkProp
	}, 1024)
	if err != nil {
		panic("secvec: compile markup component words: " + err.Error())
	}

	flowWords, err := ragel.CompileASCIIClassifier([]string{
		"(?i:sanitize|encodeURI|encodeURIComponent|escape|createHTML)", // mfSanitizer
		"(?i:window)",                                                  // mfWindow
		"(?i:document)",                                                // mfDocument
		"(?i:location)",                                                // mfLocation
		"(?i:window|self|globalThis)",                                  // mfGlobalRecv
		"(?i:onmessage)",                                               // mfMsgAttr
		"(?i:addEventListener)",                                        // mfAddListener
		"(?i:message)",                                                 // mfMsgEvent
		"(?i:data)",                                                    // mfData
		"(?i:function)",                                                // mfFunction
		"(?i:const)",                                                   // mfConst
		"(?i:new)",                                                     // mfNew
		"(?i:hash|search|href)",                                        // mfLocProp
		"(?i:cookie|referrer|URL)",                                     // mfDocProp
		"(?i:name)",                                                    // mfName
		"(?i:body)",                                                    // mfBody
		"(?i:innerText)",                                               // mfInnerText
		"(?i:localStorage|sessionStorage)",                             // mfStorage
		"(?i:getItem)",                                                 // mfGetItem
		"(?i:searchParams)",                                            // mfSearchParams
		"(?i:URLSearchParams)",                                         // mfURLSearch
		"(?i:get)",                                                     // mfGet
		"(?i:search)",                                                  // mfSearch
		"(?i:URL)",                                                     // mfURL
		"(?i:innerHTML|outerHTML|srcdoc)",                              // mfSinkProp
		"(?i:href)",                                                    // mfHref
		"(?i:assign|replace)",                                          // mfNavMethod
		"(?i:write|writeln)",                                           // mfDomWrite
		"(?i:eval|settimeout|setinterval)",                             // mfEvalFn
		"(?i:postMessage)",                                             // mfPostMsg
		`(?i:\$|jQuery)`,                                               // mfSelector
		"(?i:appendTo|prependTo|insertBefore|insertAfter)",             // mfInsertMethod
		"(?i:html)",                                                    // mfHTMLMethod
		"(?i:insertAdjacentHTML)",                                      // mfAdjHTML
		"(?i:fetch)",                                                   // mfFetch
		"(?i:alert|confirm|prompt|eval|msgbox|execute)",                // mfActionCall
		`(?i:\$eval)`,                                                  // mfEvalInterp
		"(?i:constructor)",                                             // mfDynCtor
		"(?i:(user|untrusted|unsanitized|unescaped)_?(input|html|markup|content))", // mfInputName
		"(?i:url|href|src)",                                            // mfMsgURLKey
	}, 1024)
	if err != nil {
		panic("secvec: compile markup flow words: " + err.Error())
	}

	return ragel.CompileMarkupRegionPlan(ragel.MarkupRegionSpec{
		MaxBytes:            maxMarkupRegion,
		MaxScriptBytes:      maxProofBytes,
		MaxTags:             192,
		ComponentScriptPlan: scriptComponent,
		LocalScriptPlan:     scriptLocal,
		ComponentWords:      compWords,
		FlowWords:           flowWords,
		VarClassifier:       unitLex,
		VarMask:             uint64(fieldplan.UnitVariable),
		PrefixWords:         []string{"import", "export", "function", "const"},
		ViewStartTag:        "<template>",
		DoctypePrefix:       "<!doctype html>",
		HiddenTags:          []string{"pre", "code", "template", "noscript"},
		RawTextTags:         []string{"script", "style", "textarea", "title", "iframe", "xmp"},
		InlineScriptTag:     "script",
		ScriptMimeTypes:     []string{"module", "text/javascript", "application/javascript"},
		ContainerTags:       []string{"div", "span", "p", "section", "main", "article", "li", "body", "html", "form", "aside", "header", "footer"},
		FocusTags:           focusTags,
		EventRules: []ragel.MarkupEventRule{
			{Attr: "onload", Tags: loadErrTags},
			{Attr: "onerror", Tags: loadErrTags},
			{Attr: "onfocus", Tags: focusTags},
			{Attr: "ontoggle", Tags: []string{"details"}},
		},
		DisableAttr:       "disabled",
		FocusAttr:         "autofocus",
		DestAttr:          "src",
		TypeAttr:          "type",
		StyleAttr:         "style",
		TemplateRootAttrs: []string{"ng-app", "data-ng-app"},
		NoBindingAttrs:    []string{"ng-non-bindable", "data-ng-non-bindable"},
		InlineActiveTags:  []string{"iframe", "script", "object", "embed"},
		InlineURLTags:     []string{"iframe", "img", "a", "form", "button"},
		SchemePrefix:      "javascript:",
		StyleExprPrefix:   "expression(",
		EvalComponent:     evalSecVecMarkupComponent,
		EvalScript:        evalSecVecMarkupScript,
		EvalActionCall:    evalSecVecMarkupActionCall,
		EvalInterpolation: evalSecVecMarkupInterpolation,
	})
}

func evalSecVecMarkupInterpolation(cs ragel.ClassifiedScript) bool {
	sc := &cs
	dyn := sc.HasWord(0, mfDynCtor) && sc.Kind(1) == '.' && sc.HasWord(2, mfDynCtor) &&
		sc.Kind(3) == '(' && sc.Kind(4) == ragel.ScriptQuotedToken && sc.Kind(5) == ')' && sc.CallEndsAt(6, sc.Count)
	evalCall := sc.HasWord(0, mfEvalInterp) && sc.Count == 4 &&
		sc.CallEndsAt(1, 4) && sc.Kind(2) == ragel.ScriptQuotedToken && sc.Tokens[2].Flags&ragel.TokFlagQuoteActionCall != 0
	return dyn || evalCall
}

func evalSecVecMarkupActionCall(cs ragel.ClassifiedScript) bool {
	sc := &cs
	i := 0
	if sc.HasWord(0, mfWindow) && sc.Kind(1) == '.' {
		i += 2
	}
	z := sc.Count
	if sc.Kind(z-1) == ';' {
		z--
	}
	return sc.HasWord(i, mfActionCall) && sc.Kind(i+1) == '(' && int(sc.Tokens[i+1].Mate) == z-1 && i+2 < z-1
}

// --- SecVec Component state/view sink binding policy (React/Vue) ---

func evalSecVecMarkupComponent(cs ragel.ClassifiedScript) bool {
	c := &cs
	if c.IsView {
		return evalSecVecViewBinding(c)
	}
	return evalSecVecStateBinding(c)
}

func compResponseEnd(c *ragel.ClassifiedScript, i int) int {
	if !c.HasWord(i, mcFetch) || c.Kind(i-1) == '.' || c.Kind(i+1) != '(' || c.CloseAt(i+1) != i+3 ||
		(c.Kind(i+2) != ragel.ScriptQuotedToken && c.Kind(i+2) != ragel.ScriptIdentifierToken) {
		return -1
	}
	i += 4
	if c.Kind(i) != '.' || !c.HasWord(i+1, mcThen) || c.Kind(i+2) != '(' {
		return -1
	}
	last := c.CloseAt(i + 2)
	i += 3
	paramID := uint16(0)
	if c.Kind(i) == ragel.ScriptIdentifierToken {
		paramID = c.Tokens[i].IdentID
	} else if c.Kind(i) == '(' && c.CloseAt(i) == i+2 && c.Kind(i+1) == ragel.ScriptIdentifierToken {
		paramID = c.Tokens[i+1].IdentID
		i += 2
	}
	if paramID == 0 || c.Kind(i+1) != ragel.ScriptArrowToken ||
		c.Kind(i+2) != ragel.ScriptIdentifierToken || c.Tokens[i+2].IdentID != paramID ||
		c.Kind(i+3) != '.' || !c.HasWord(i+4, mcJSON) || c.Kind(i+5) != '(' || c.CloseAt(i+5) != i+6 || last != i+7 {
		return -1
	}
	return last + 1
}

func evalSecVecStateBinding(c *ragel.ClassifiedScript) bool {
	for i := 0; i < c.Count; i++ {
		if !c.HasWord(i, mcConst) || c.Kind(i+1) != '[' || c.CloseAt(i+1) != i+5 || c.Kind(i+3) != ',' ||
			c.Kind(i+6) != '=' || !c.HasWord(i+7, mcUseState) || c.Kind(i+8) != '(' {
			continue
		}
		if c.Kind(i+2) != ragel.ScriptIdentifierToken || c.Kind(i+4) != ragel.ScriptIdentifierToken {
			continue
		}
		stateID, setterID := c.Tokens[i+2].IdentID, c.Tokens[i+4].IdentID
		if stateID == 0 || setterID == 0 || stateID == setterID {
			continue
		}
		end := -1
		for j := i - 1; j >= 0; j-- {
			if c.Kind(j) == '{' && c.CloseAt(j) > i {
				if c.Kind(j-1) == ')' || c.Kind(j-1) == ragel.ScriptArrowToken {
					end = c.CloseAt(j)
				}
				break
			}
		}
		bound := false
		for j := c.CloseAt(i+8) + 1; j < end; j++ {
			if c.HasWord(j, mcFunction) || c.HasWord(j, mcExport) {
				break
			}
			if c.HasWord(j, mcFetch) {
				k := compResponseEnd(c, j)
				if k > 0 && c.Kind(k) == '.' && c.HasWord(k+1, mcThen) && c.Kind(k+2) == '(' &&
					c.Kind(k+3) == ragel.ScriptIdentifierToken && c.Tokens[k+3].IdentID == setterID &&
					c.CloseAt(k+2) == k+4 && c.Kind(k+5) == ';' {
					bound = true
					j = k + 4
					continue
				}
			}
			if c.Kind(j) == ragel.ScriptIdentifierToken && (c.Tokens[j].IdentID == setterID ||
				(c.Tokens[j].IdentID == stateID && c.Kind(j-1) != '.' && c.Kind(j+1) == '=')) {
				break
			}
			if c.HasWord(j, mcReturn) {
				if bound && evalSecVecRenderBinding(c, j+1, stateID) {
					return true
				}
				break
			}
		}
	}
	return false
}

func evalSecVecRenderBinding(c *ragel.ClassifiedScript, i int, stateID uint16) bool {
	end := c.CloseAt(i)
	if c.Kind(i) != '(' || c.Kind(i+1) != '<' || end <= i+1 {
		return false
	}
	var itemID uint16
	until := -1
	for j := i + 1; j < end; j++ {
		if c.Kind(j) == ragel.ScriptIdentifierToken && c.Tokens[j].IdentID == stateID &&
			c.Kind(j-1) == '{' && c.Kind(j+1) == '.' && c.HasWord(j+2, mcMap) && c.Kind(j+3) == '(' {
			until = c.CloseAt(j + 3)
			k := j + 4
			itemID = 0
			if c.Kind(k) == ragel.ScriptIdentifierToken {
				itemID = c.Tokens[k].IdentID
			} else if c.Kind(k) == '(' && c.CloseAt(k) == k+2 && c.Kind(k+1) == ragel.ScriptIdentifierToken {
				itemID = c.Tokens[k+1].IdentID
				k += 2
			}
			if itemID == 0 || c.Kind(k+1) != ragel.ScriptArrowToken || c.Kind(k+2) != '(' || c.Kind(k+3) != '<' || c.CloseAt(k+2) != until-1 {
				return false
			}
			j = k + 2
			continue
		}
		if c.Kind(j) == ragel.ScriptArrowToken || c.HasWord(j, mcFunction) {
			return false
		}
		if !c.HasWord(j, mcRawSinkAttr) || c.Kind(j-2) != '<' || c.Kind(j-1) != ragel.ScriptIdentifierToken ||
			c.Kind(j+1) != '=' || c.Kind(j+2) != '{' || c.Kind(j+3) != '{' || !c.HasWord(j+4, mcRawSinkProp) || c.Kind(j+5) != ':' {
			continue
		}
		if c.Kind(j+6) != ragel.ScriptIdentifierToken {
			continue
		}
		vID := c.Tokens[j+6].IdentID
		if vID != stateID && (j >= until || itemID == 0 || vID != itemID) {
			continue
		}
		k := j + 7
		for c.Kind(k) == '.' && c.Kind(k+1) == ragel.ScriptIdentifierToken {
			k += 2
		}
		if c.CloseAt(j+3) == k && c.CloseAt(j+2) == k+1 && c.Kind(k+2) == '/' && c.Kind(k+3) == '>' && k+3 < end {
			return true
		}
	}
	return false
}

func evalSecVecViewBinding(c *ragel.ClassifiedScript) bool {
	end := c.Count - 4
	if c.Kind(end) != '<' || c.Kind(end+1) != '/' || !c.HasWord(end+2, mcScriptTag) || c.Kind(end+3) != '>' {
		return false
	}
	var slots [8]uint16
	n := 0
	script := -1
	inTag := false
	for i := 3; i < end; i++ {
		switch c.Kind(i) {
		case '<':
			if c.Kind(i+1) == '/' && c.HasWord(i+2, mcViewTag) && c.Kind(i+3) == '>' {
				script = i + 4
				break
			}
			if c.Kind(i+1) == '!' || c.HasWord(i+1, mcViewBlocked) {
				return false
			}
			inTag = c.Kind(i+1) == ragel.ScriptIdentifierToken
		case '>':
			inTag = false
		case ragel.ScriptIdentifierToken:
			if !inTag || !c.HasWord(i, mcViewDirL) || c.Kind(i+1) != '-' || !c.HasWord(i+2, mcViewDirR) || c.Kind(i+3) != '=' || c.Kind(i+4) != ragel.ScriptQuotedToken {
				continue
			}
			if c.Tokens[i].Flags&ragel.TokFlagPrevSpace == 0 || n == len(slots) {
				return false
			}
			if c.Tokens[i+4].Flags&ragel.TokFlagQuoteVarPair != 0 {
				slots[n] = c.Tokens[i+4].QuoteSeg0ID
				n++
			}
		}
		if script >= 0 {
			break
		}
	}
	if n == 0 || script < 0 || c.Kind(script) != '<' || !c.HasWord(script+1, mcScriptTag) || c.Kind(script+2) != '>' ||
		!c.HasWord(script+3, mcExport) || !c.HasWord(script+4, mcDefault) || c.Kind(script+5) != '{' {
		return false
	}
	block := c.CloseAt(script + 5)
	if block != end-1 && !(block == end-2 && c.Kind(block+1) == ';') {
		return false
	}
	for i := script + 6; i < block; i++ {
		if !c.HasWord(i, mcConst) {
			continue
		}
		if evalSecVecAssignedResponse(c, i+1, slots[:n], block) {
			return true
		}
	}
	return false
}

func evalSecVecAssignedResponse(c *ragel.ClassifiedScript, i int, props []uint16, end int) bool {
	var names [8]uint16
	n := 0
	batch := c.Kind(i) == '['
	if batch {
		i++
	}
	for {
		if n == len(names) || c.Kind(i) != ragel.ScriptIdentifierToken {
			return false
		}
		names[n] = c.Tokens[i].IdentID
		n++
		i++
		if !batch || c.Kind(i) != ',' {
			break
		}
		i++
	}
	if batch {
		if c.Kind(i) != ']' {
			return false
		}
		i++
	}
	if c.Kind(i) != '=' || !c.HasWord(i+1, mcAwait) {
		return false
	}
	i += 2
	if batch {
		if !c.HasWord(i, mcPromise) || c.Kind(i+1) != '.' || !c.HasWord(i+2, mcAll) || c.Kind(i+3) != '(' || c.Kind(i+4) != '[' {
			return false
		}
		i += 5
	}
	for j := 0; j < n; j++ {
		if j > 0 {
			if c.Kind(i) != ',' {
				return false
			}
			i++
		}
		i = compResponseEnd(c, i)
		if i < 0 {
			return false
		}
	}
	if batch {
		if c.Kind(i) == ',' {
			i++
		}
		if c.Kind(i) != ']' || c.Kind(i+1) != ')' {
			return false
		}
		i += 2
	}
	if c.Kind(i) != ';' {
		return false
	}
	for i++; i+4 < end && c.HasWord(i, mcThis) && c.Kind(i+1) == '.' && c.Kind(i+3) == '='; i += 6 {
		if c.Kind(i+5) != ';' {
			return false
		}
		if c.Kind(i+2) != ragel.ScriptIdentifierToken || c.Kind(i+4) != ragel.ScriptIdentifierToken {
			continue
		}
		propID := c.Tokens[i+2].IdentID
		rhsID := c.Tokens[i+4].IdentID
		for _, prop := range props {
			if prop != propID {
				continue
			}
			for _, name := range names[:n] {
				if name == rhsID {
					return true
				}
			}
		}
	}
	return false
}

// --- SecVec Script source-to-sink DOM-XSS policy ---

func evalSecVecMarkupScript(cs ragel.ClassifiedScript) bool {
	sc := &cs
	if evalSecVecMarkupFlow(sc) {
		return true
	}
	for i := 0; i < sc.Count; i++ {
		if !sc.HasWord(i, mfFetch) || sc.Kind(i+1) != '(' || sc.Kind(i+2) != ragel.ScriptQuotedToken || sc.Kind(i+3) != '+' {
			continue
		}
		if sc.Tokens[i+2].Flags&ragel.TokFlagQuoteNetRef == 0 {
			continue
		}
		if i > 0 && sc.Kind(i-1) == '.' && !sc.HasWord(i-2, mfWindow) {
			continue
		}
		end := sc.EndExpr(i + 2)
		if end <= int(sc.Tokens[i+1].Mate) && evalSecVecFlowInput(sc, i+4, end, -1) {
			return true
		}
	}
	return false
}

func evalSecVecMessageParam(sc *ragel.ClassifiedScript) (param, from, to int) {
	i := 0
	if sc.HasWord(0, mfWindow) && sc.Kind(1) == '.' {
		i = 2
	}
	switch {
	case sc.HasWord(i, mfMsgAttr) && sc.Kind(i+1) == '=':
		i += 2
	case sc.HasWord(i, mfAddListener) && sc.Kind(i+1) == '(' && sc.QuoteHasWord(i+2, mfMsgEvent) && sc.Kind(i+3) == ',':
		i += 4
	default:
		return -1, 0, 0
	}
	fn := sc.HasWord(i, mfFunction)
	if fn {
		i++
	}
	if sc.Kind(i) == '(' && sc.Kind(i+1) == ragel.ScriptIdentifierToken && sc.Kind(i+2) == ')' {
		param = i + 1
		i += 3
	} else if !fn && sc.Kind(i) == ragel.ScriptIdentifierToken {
		param = i
		i++
	} else {
		return -1, 0, 0
	}
	if !fn {
		if sc.Kind(i) != ragel.ScriptArrowToken {
			return -1, 0, 0
		}
		i++
	}
	if sc.Kind(i) == '{' {
		return param, i + 1, int(sc.Tokens[i].Mate)
	}
	if fn {
		return -1, 0, 0
	}
	return param, i, sc.EndExpr(i)
}

func evalSecVecFlowInput(sc *ragel.ClassifiedScript, a, z, param int) bool {
	var paramID uint16
	if param >= 0 && param < sc.Count {
		paramID = sc.Tokens[param].IdentID
	}
	for i := a; i < z; i++ {
		if sc.Kind(i) != ragel.ScriptIdentifierToken {
			continue
		}
		if sc.HasWord(i, mfSanitizer) {
			return false
		}
		if i+2 >= z || sc.Kind(i+1) != '.' {
			continue
		}
		if param >= 0 && sc.HasWord(i+2, mfData) && sc.Tokens[i].IdentID == paramID {
			return true
		}
		if sc.Kind(i-1) == '.' && !sc.HasWord(i-2, mfWindow) && !sc.HasWord(i-2, mfDocument) {
			continue
		}
		if (sc.HasWord(i, mfLocation) && sc.HasWord(i+2, mfLocProp)) ||
			(sc.HasWord(i, mfDocument) && sc.HasWord(i+2, mfDocProp)) ||
			(sc.HasWord(i, mfWindow) && sc.HasWord(i+2, mfName)) {
			return true
		}
		if sc.HasWord(i, mfDocument) && sc.HasWord(i+2, mfBody) &&
			i+4 < z && sc.Kind(i+3) == '.' && sc.HasWord(i+4, mfInnerText) {
			return true
		}
		if sc.Kind(i+3) == '(' {
			if (sc.HasWord(i, mfStorage) && sc.HasWord(i+2, mfGetItem)) ||
				((sc.HasWord(i, mfSearchParams) || sc.HasWord(i, mfURLSearch)) && sc.HasWord(i+2, mfGet)) {
				return true
			}
		}
	}
	return evalSecVecBoundQueryValue(sc, a, z)
}

func evalSecVecBoundQueryValue(sc *ragel.ClassifiedScript, a, z int) bool {
	if a < 16 || !sc.HasWord(0, mfConst) || sc.Kind(1) != ragel.ScriptIdentifierToken || sc.Kind(2) != '=' ||
		!sc.HasWord(3, mfNew) || !sc.HasWord(4, mfURLSearch) || sc.Kind(5) != '(' {
		return false
	}
	loc := 6
	if sc.HasWord(loc, mfWindow) && sc.Kind(loc+1) == '.' {
		loc += 2
	}
	if !sc.HasWord(loc, mfLocation) || sc.Kind(loc+1) != '.' || !sc.HasWord(loc+2, mfSearch) || int(sc.Tokens[5].Mate) != loc+3 {
		return false
	}
	i := loc + 4
	if sc.Kind(i) != ';' || !sc.HasWord(i+1, mfConst) || sc.Kind(i+2) != ragel.ScriptIdentifierToken || sc.Kind(i+3) != '=' ||
		sc.Kind(i+4) != ragel.ScriptIdentifierToken || sc.Tokens[i+4].IdentID != sc.Tokens[1].IdentID || sc.Kind(i+5) != '.' ||
		!sc.HasWord(i+6, mfGet) || sc.Kind(i+7) != '(' || sc.Kind(i+8) != ragel.ScriptQuotedToken ||
		sc.Kind(i+9) != ')' || sc.Kind(i+10) != ';' || a < i+11 {
		return false
	}
	for j := i + 11; j < a; j++ {
		switch sc.Kind(j) {
		case ';', '{', '}':
			return false
		}
	}
	valID := sc.Tokens[i+2].IdentID
	for j := a; j < z; j++ {
		if sc.Kind(j) == ragel.ScriptIdentifierToken && sc.Tokens[j].IdentID == valID &&
			(j == a || sc.Kind(j-1) == '+') && (j+1 == z || sc.Kind(j+1) == '+') {
			return true
		}
	}
	return false
}

func evalSecVecNamedHTMLInput(sc *ragel.ClassifiedScript, a, z int) bool {
	if z != a+1 || !sc.HasWord(a, mfInputName) {
		return false
	}
	fid := sc.Tokens[a].FoldIdentID
	for i := 0; i < a; i++ {
		if sc.Kind(i) == ragel.ScriptIdentifierToken && sc.Tokens[i].FoldIdentID == fid {
			return false
		}
	}
	return true
}

func evalSecVecLiteralActiveHTML(sc *ragel.ClassifiedScript, a, z int) bool {
	return z == a+1 && sc.Kind(a) == ragel.ScriptQuotedToken && sc.Tokens[a].Flags&ragel.TokFlagQuoteActiveHTML != 0
}

func evalSecVecMarkupFlow(sc *ragel.ClassifiedScript) bool {
	param, a, z := evalSecVecMessageParam(sc)
	if param < 0 {
		a, z = 0, sc.Count
	}
	for i := a; i < z; i++ {
		if sc.Kind(i) != ragel.ScriptIdentifierToken {
			continue
		}
		// computedCall: global[input](...)
		if !(i > 0 && sc.Kind(i-1) == '.') && sc.HasWord(i, mfGlobalRecv) && sc.Kind(i+1) == '[' {
			j := int(sc.Tokens[i+1].Mate)
			if j+2 < z && sc.Kind(j+1) == '(' && int(sc.Tokens[j+1].Mate) < z && evalSecVecFlowInput(sc, i+2, j, param) {
				return true
			}
		}
		// Assignment sinks
		if (sc.Kind(i+1) == '=' || sc.Kind(i+1) == ragel.ScriptAppendToken) && i+2 < z {
			j := sc.EndExpr(i + 2)
			if sc.Kind(i-1) == '.' && sc.HasWord(i, mfSinkProp) &&
				(evalSecVecFlowInput(sc, i+2, j, param) || evalSecVecNamedHTMLInput(sc, i+2, j) || evalSecVecLiteralActiveHTML(sc, i+2, j)) {
				return true
			}
			if (sc.HasWord(i, mfLocation) || (sc.HasWord(i-2, mfLocation) && sc.Kind(i-1) == '.' && sc.HasWord(i, mfHref))) &&
				evalSecVecFlowInput(sc, i+2, j, param) {
				return true
			}
		}
		if sc.Kind(i+1) != '(' {
			continue
		}
		start, stop := i+2, int(sc.Tokens[i+1].Mate)
		if start >= stop || stop > z {
			continue
		}
		end := sc.EndExpr(start)
		// selectorInsertion: ($|jQuery)(input).(appendTo|...)(str)
		if sc.Kind(i-1) == '.' && sc.Kind(i-2) == ')' && i+3 < z && sc.HasWord(i, mfInsertMethod) {
			open := int(sc.Tokens[i-2].Mate)
			if sc.HasWord(open-1, mfSelector) && sc.Kind(open-2) != '.' &&
				sc.Kind(i+2) == ragel.ScriptQuotedToken && sc.Kind(i+3) == ')' && evalSecVecFlowInput(sc, open+1, i-2, param) {
				return true
			}
		}
		if sc.HasWord(i, mfHTMLMethod) && sc.Kind(i-1) == '.' && sc.Kind(i-2) == ')' && end == stop {
			open := int(sc.Tokens[i-2].Mate)
			if sc.HasWord(open-1, mfSelector) && sc.Kind(open-2) != '.' && evalSecVecFlowInput(sc, start, end, param) {
				return true
			}
		}
		if sc.Kind(i-1) == '.' && sc.HasWord(i, mfAdjHTML) && end < stop && evalSecVecFlowInput(sc, end+1, stop, param) {
			return true
		}
		if sc.Kind(i-1) == '.' && sc.HasWord(i-2, mfDocument) && sc.HasWord(i, mfDomWrite) &&
			(evalSecVecFlowInput(sc, start, end, param) || evalSecVecNamedHTMLInput(sc, start, end)) {
			return true
		}
		if sc.Kind(i-1) == '.' && sc.HasWord(i-2, mfLocation) && sc.HasWord(i, mfNavMethod) && evalSecVecFlowInput(sc, start, end, param) {
			return true
		}
		if sc.HasWord(i, mfEvalFn) || (sc.HasWord(i, mfFunction) && sc.HasWord(i-1, mfNew)) {
			if evalSecVecFlowInput(sc, start, end, param) || evalSecVecLocationParam(sc, start, end) {
				return true
			}
		}
		if sc.HasWord(i, mfPostMsg) && end+2 == stop && sc.Kind(end+1) == ragel.ScriptQuotedToken && sc.Tokens[end+1].Flags&ragel.TokFlagQuoteStar != 0 {
			if evalSecVecFlowInput(sc, start, end, param) || evalSecVecScriptMessage(sc, start, end) {
				return true
			}
		}
	}
	return false
}

func evalSecVecLocationParam(sc *ragel.ClassifiedScript, a, z int) bool {
	if !sc.HasWord(a, mfNew) || !sc.HasWord(a+1, mfURL) || sc.Kind(a+2) != '(' {
		return false
	}
	i := a + 3
	if sc.HasWord(i, mfWindow) && sc.Kind(i+1) == '.' {
		i += 2
	}
	if !sc.HasWord(i, mfLocation) || sc.Kind(i+1) != ')' || sc.Kind(i+2) != '.' ||
		!sc.HasWord(i+3, mfSearchParams) || sc.Kind(i+4) != '.' || !sc.HasWord(i+5, mfGet) {
		return false
	}
	return z == i+9 && sc.Kind(i+6) == '(' && sc.Kind(i+7) == ragel.ScriptQuotedToken && sc.Kind(i+8) == ')'
}

func evalSecVecScriptMessage(sc *ragel.ClassifiedScript, start, end int) bool {
	if sc.Kind(start) != '{' || int(sc.Tokens[start].Mate) != end-1 {
		return false
	}
	for i := start + 1; i < end-1; {
		if (sc.Kind(i) != ragel.ScriptIdentifierToken && sc.Kind(i) != ragel.ScriptQuotedToken) || sc.Kind(i+1) != ':' {
			return false
		}
		z := sc.EndExpr(i + 2)
		if z == i+3 && sc.Kind(i+2) == ragel.ScriptQuotedToken && sc.AnyWord(i, mfMsgURLKey) {
			if sc.Tokens[i+2].Flags&ragel.TokFlagQuoteSchemeCall != 0 {
				return true
			}
		}
		i = z + 1
	}
	return false
}

func browserRegionPrefix(b []byte) bool {
	return len(b) > 0 && (b[0] == '<' || operandStarts(b, "import") || operandStarts(b, "export") || operandStarts(b, "function") || operandStarts(b, "const"))
}

func (t *browserTag) inlineScript() bool {
	return eqFoldASCII(t.name, "script") && !t.selfClosing && t.dest == nil &&
		(t.kind == nil || eqFoldASCII(t.kind, "module") || eqFoldASCII(t.kind, "text/javascript") || eqFoldASCII(t.kind, "application/javascript"))
}

func (t *browserTag) actionableEvent() bool {
	return t.event != nil && !t.ambiguousEvent && !t.disabled && (!focusControl(t.name) || t.autofocus) &&
		(browserActionCall(t.event) || scriptBodyAction(t.event))
}

func activeMarkupRegion(raw []byte) (int, int) {
	return secVecMarkupRegionPlan.EvalBytes(raw)
}

func scriptBodyAction(b []byte) bool {
	return secVecMarkupRegionPlan.EvalScriptActionBytes(b)
}

func (d *docContextTrackState) markupRegion(c *ragel.ActionCtx) {
	if a, z := secVecMarkupRegionPlan.EvalTrack(c); z > 0 {
		c.SetReg(d.spec.regs.activeMarkup, int32(a<<16|z))
	}
}

func (s *payloadStream) locateMarkupRegion(r *PayloadDetection) {
	if r.Alert || r.Prediction.AllowlistVetoed || s.ws.mathFoldCount != 0 || s.sum.benignSerialized || len(s.raw) != len(s.bytes) {
		return
	}
	v := int(s.ws.sc.TrackReg(ragel.TrackRaw, s.engine.regs.activeMarkup))
	a, z := v>>16, v&0xffff
	if a >= 0 && a < z && z <= len(s.raw) {
		r.markupRegionMatch(a, z)
	}
}

func (r *PayloadDetection) markupRegionMatch(a, z int) {
	r.Alert, r.Review, r.Family = true, false, ClassXSS
	r.Source, r.Risk = PayloadFromBehavior, 1
	r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteStart: a, ByteEnd: z, DominantChain: "active_markup_region"}
}
