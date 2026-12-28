package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

const maxMarkupRegion = 8192

var secVecMarkupRegionPlan = compileSecVecMarkupRegionPlan()

func compileSecVecMarkupRegionPlan() *ragel.MarkupRegionPlan {
	unitLex, _ := fieldplan.UnitClassifiers()
	loadErrTags := []string{"svg", "body", "img", "iframe", "audio", "video", "source"}
	focusTags := []string{"input", "textarea", "button", "select"}

	return ragel.CompileMarkupRegionPlan(ragel.MarkupRegionSpec{
		MaxBytes:            maxMarkupRegion,
		MaxScriptBytes:      maxProofBytes,
		MaxTags:             192,
		ComponentScriptPlan: scriptComponent,
		LocalScriptPlan:     scriptLocal,
		PrefixWords:         []string{"import", "export", "function", "const"},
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
		Component: ragel.MarkupComponentSpec{
			ViewStartTag:  "<template>",
			ViewTagName:   "template",
			ViewDirLeft:   "v",
			ViewDirRight:  "html",
			ViewBlocked:   []string{"code", "pre", "template", "textarea"},
			ScriptTag:     "script",
			ExportKw:      "export",
			DefaultKw:     "default",
			ConstKw:       "const",
			AwaitKw:       "await",
			PromiseObj:    "Promise",
			AllMethod:     "all",
			ThisKw:        "this",
			ReturnKw:      "return",
			FunctionKw:    "function",
			HookFn:        "useState",
			FetchFn:       "fetch",
			ThenFn:        "then",
			JSONFn:        "json",
			MapFn:         "map",
			RawSinkAttr:   "dangerouslySetInnerHTML",
			RawSinkProp:   "__html",
			VarClassifier: unitLex,
			VarMask:       uint64(fieldplan.UnitVariable),
		},
		Flow: ragel.MarkupFlowSpec{
			Sanitizers:       []string{"sanitize", "encodeURI", "encodeURIComponent", "escape", "createHTML"},
			WindowObj:        "window",
			DocumentObj:      "document",
			LocationObj:      "location",
			GlobalReceivers:  []string{"window", "self", "globalThis"},
			MessageEventAttr: "onmessage",
			AddListenerFn:    "addEventListener",
			MessageEventName: "message",
			MessageDataProp:  "data",
			FunctionKw:       "function",
			ConstKw:          "const",
			NewKw:            "new",
			SourcePairs: [][2]string{
				{"location", "hash"}, {"location", "search"}, {"location", "href"},
				{"document", "cookie"}, {"document", "referrer"}, {"document", "URL"},
				{"window", "name"},
			},
			SourceBodyObj:  "document",
			SourceBodyMid:  "body",
			SourceBodyLeaf: "innerText",
			SourceCallPairs: [][2]string{
				{"localStorage", "getItem"}, {"sessionStorage", "getItem"},
				{"searchParams", "get"}, {"URLSearchParams", "get"},
			},
			URLSearchObj:      "URLSearchParams",
			URLSearchGet:      "get",
			URLSearchProp:     "search",
			URLObj:            "URL",
			URLParamsProp:     "searchParams",
			SinkProps:         []string{"innerHTML", "outerHTML", "srcdoc"},
			NavObj:            "location",
			NavProp:           "href",
			NavMethods:        []string{"assign", "replace"},
			DomWriteMethods:   []string{"write", "writeln"},
			EvalFuncs:         []string{"eval", "settimeout", "setinterval"},
			CtorEvalFunc:      "Function",
			PostMsgFn:         "postMessage",
			SelectorObjs:      []string{"$", "jQuery"},
			InsertMethods:     []string{"appendTo", "prependTo", "insertBefore", "insertAfter"},
			HTMLMethod:        "html",
			AdjHTMLMethod:     "insertAdjacentHTML",
			FetchFn:           "fetch",
			ActionCalls:       []string{"alert", "confirm", "prompt", "eval", "msgbox", "execute"},
			EvalInterpCall:    "$eval",
			DynCtorProp:       "constructor",
			InputNamePrefixes: []string{"user", "untrusted", "unsanitized", "unescaped"},
			InputNameSuffixes: []string{"input", "html", "markup", "content"},
			MsgURLKeys:        []string{"url", "href", "src"},
			SchemePrefix:      "javascript:",
			InlineActiveTags:  []string{"iframe", "script", "object", "embed"},
			InlineStyleExpr:   "expression(",
			InlineURLTags:     []string{"iframe", "img", "a", "form", "button"},
		},
	})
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
