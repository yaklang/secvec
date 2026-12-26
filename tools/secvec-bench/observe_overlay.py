"""Produce temporary diagnostic builds. The source and module cache stay read-only."""

import json
from pathlib import Path
import re
import shutil
import statistics
import tempfile

ROOT = Path(__file__).resolve().parents[2]
MINI = "github.com/yaklang/minirehs"
PROBE = 'import svprobe "github.com/yaklang/secvec/cmd/secvec-http-bench/probe"'
FIELD = "len(w.frame.batch.rawSlices[index])"

# Inputs are local to a scope. Do not add nested times or byte counts.
STAGES = {
    "http_review": {"detectInto": "len(raw)"},
    "http_multi": {"prepareHTTPMulti": "len(raw)"},
    "http_flow": {"dissectHTTP": "len(rawReq)"},
    "http_regions": {
        "scan": "0", "consume": "len(raw)", "observeWithModeCore": FIELD,
        "projectScannedToken": "len(raw)",
    },
    "sparse_active_v042": {
        "trySkipPreC99ZeroSignal": "len(raw)", "tryVerifyPreC99PureASCIIZeroSignal": "len(raw)",
        "trySkipPostC99ZeroSignal": "len(raw)", "canSkipPostC99Obfuscation": "len(raw)",
    },
    "http_behavior": {"inspectFieldBehavior": FIELD, "captureObfuscation": FIELD,
                      "completeArgument": "len(raw)"},
    "payload_scalar_proof": {"scalarTrackWithViews": "len(raw)"},
    "morpheme_field": {"observeIsland": FIELD},
    "morpheme_detection": {"readView": "len(raw)"},
    "mr/regions": {"Flush": "0"},
    "mr/stream_exec": {
        "scanStreamArenaWS": "svprobe.Size(inputs)", "finishRawAndDecodeStage": "len(data)-startI",
        "finishDecodedAndB64Stage": "len(data)", "prepareB64Stage": "0",
        "EnsureMorpheme": "len(raw)",
    },
    "mr/stream_cgo": {"runC99ArenaFast": "svprobe.Size(bData)",
                      "runC99RawFast": "0", "runC99TracksBatchFast": "0"},
}


def inject(text, function, code):
    # Refuse to skip a probe when the corresponding declaration changes.
    pattern = r"^func (?:\([^\n]*?\) )?" + re.escape(function) + r"\([^{};]*?\)[^{}\n]*\{\n"
    matches = list(re.finditer(pattern, text, re.M))
    if len(matches) != 1:
        raise ValueError(f"expected one declaration of {function}, got {len(matches)}")
    at = matches[0].end()
    return text[:at] + code + "\n" + text[at:]


def patch(text, fragment, replacement):
    if text.count(fragment) != 1:
        raise ValueError("missing or ambiguous probe location " + fragment[:70])
    return text.replace(fragment, replacement)


def setup_stages(sources, cgo):
    for name, funcs in STAGES.items():
        if not cgo and name == "mr/stream_cgo":
            continue
        for func, size in funcs.items():
            sources[name] = inject(sources[name], func, f'defer svprobe.Start("{func}",{size}).Stop()')
    sources["http_cookie_plan"] = inject(sources["http_cookie_plan"], "consumeCookiePairs",
      'defer svprobe.Start("cookie.frame",0).Stop()')
    # A wire cursor initially borrows the unconsumed HTTP suffix. The
    # actual width is known only after the final pair has committed.
    sources["mr/cookie_line"] = inject(sources["mr/cookie_line"], "CloseCookie",
      'defer func(){svprobe.Add("cookie.header",out.ValueEnd-out.ValueStart)}()')
    # Separate framing from downstream consumption. For the JSON token
    # readers the argument is the unconsumed suffix, not the token width.
    # The passes overlay records the committed length at return.
    for file, fn, label, width in (
        ("sparse_active_v042", "isStrictCleanTelemetryCookie", "cookie.telemetry", "len(view)"),
        ("http_form_plan", "extractPairs", "form.frame", "len(raw)"),
        ("http_assignment_plan", "read", "form.independent", "len(raw)"),
        ("http_assignment_plan", "proof", "form.wire_proof", "len(raw)"),
        ("rules_hpp_record", "comparePairs", "form.compare", "len(s)"),
        ("http_media_plan", "consumeMedia", "media.project", "len(raw)"),
        ("http_cookie_assignment", "inspectCookieAssignments", "cookie.assignments", "len(b)"),
        ("mr/http_plan", "controlLine", "header.control", "0"),
        ("mr/http_start", "Split", "message.start", "0"),
        ("mr/json_container", "next", "json.container", "0"),
        ("mr/json_container_string", "stringBytes", "json.value", "0"),
        ("mr/chunked", "Next", "transport.chunk", "0"),
        ("mr/multipart", "Feed", "multipart.frame", "0"),
        ("mr/header_plan", "split", "header.frame", "0"),
        ("mr/json_string", "read", "json.string", "0"),
        ("mr/json_scalar", "readField", "json.scalar", "0"),
    ):
        sources[file] = inject(sources[file], fn, f'defer svprobe.Start("{label}",{width}).Stop()')
    # The generic scopes include the nested Cookie scope. Sum only self
    # times when accounting for work across all locations.
    for name, fn, label, idx in (
        ("sparse_active_v042", "trySkipPreC99ZeroSignal","pre","index"),
        ("sparse_active_v042", "trySkipPostC99ZeroSignal","post","index"),
        ("http_regions", "consume","consume","i"),
    ):
        at = f'defer svprobe.Start("{fn}",len(raw)).Stop()'
        extra = 'if w.frame.batch.slots['+idx+'].loc==LocCookie {defer svprobe.Start("cookie.'+label+'",len(raw)).Stop()}'
        sources[name]=patch(sources[name],at,at+chr(10)+extra)
    s = sources["http_regions"]
    s = patch(s, "if skipped {\n\t\t\t\tcontinue",
              'if skipped {\nsvprobe.Add("pre.skipped",len(raw));if b.slots[i].loc==LocCookie {svprobe.Add("cookie.pre.skipped",len(raw))}\ncontinue')
    at = "if shape, fit, ok := w.trySkipPostC99ZeroSignal(i, raw); ok {"
    sources["http_regions"] = patch(s, at, at + '\nsvprobe.Add("post.skipped",len(raw));if w.frame.batch.slots[i].loc==LocCookie {svprobe.Add("cookie.post.skipped",len(raw))}')
    s = inject(sources["mr/stream_exec"], "finishRawAndDecodeStage", "svprobe.RawStart(lv.n,startI)")
    at = "newI := p.runC99RawFast(data, i, opts, sc, lv)"
    sources["mr/stream_exec"] = patch(s, at, at + "\nsvprobe.NativeAdvance(i,newI,n)")


def overlay(folder, dep, mode, cgo):
    def path(name):
        if name.startswith("morpheme/"):
            return dep / (name + ".go")
        if name.startswith("mr/"):
            return dep / "ragel" / (name[3:] + ".go")
        return ROOT / (name + ".go")

    class Sources(dict):
        def __missing__(self, key):
            text = self[key] = path(key).read_text(encoding="utf8")
            return text

    sources = Sources()
    if mode == "stages":
        setup_stages(sources, cgo)
    elif mode == "passes":
        setup_passes(sources)
    else:
        raise ValueError(mode)
    hook = "Passes" if mode == "passes" else ""
    entry = "cmd/secvec-http-bench/observe"
    sources[entry] += f"""
func init() {{
    instrumented.mode = "{mode}"
    instrumented.begin = svprobe.Begin{hook}
    instrumented.end = svprobe.End{hook}
}}
"""
    mapping = {}
    for name, text in sources.items():
        package = re.search(r"^package \w+\n", text, re.M)
        if not package:
            raise ValueError("missing package " + name)
        text = text[:package.end()] + PROBE + "\n" + text[package.end():]
        src = folder / (name.replace("/", "-") + ".go")
        src.write_text(text, encoding="utf8")
        mapping[str(path(name))] = str(src)
    result = folder / "overlay.json"
    result.write_text(json.dumps({"Replace": mapping}), encoding="utf8")
    return result


def validate_stages(obs):
    rows, counts = obs["Timings"], obs["Counts"]
    for name, row in rows.items():
        if not 0 <= row["SelfNs"] <= row["InclusiveNs"]:
            raise ValueError("invalid exclusive timing " + name)
    if sum(row["SelfNs"] for row in rows.values()) != rows["detectInto"]["InclusiveNs"]:
        raise ValueError("stage partition does not reconcile")

    def size(name):
        return counts.get("raw." + name, {}).get("Bytes", 0)
    if size("initial_native_committed") + size("remaining") != size("input"):
        raise ValueError("entry cursor totals do not reconcile")
    resumed = size("native_continuation") + size("native_from_zero")
    if resumed > size("remaining"):
        raise ValueError("native continuation exceeds remaining bytes")


def validate_passes(obs):
    # The wire, field, normalized and scratch views must partition each
    # operation. A scratch slice has no identity for a repeated visit.
    views = (".wire", ".raw", ".norm", ".unresolved")
    # Every post-scan request either computes the proof or reuses the
    # field-local answer. Pre-scan observations have no committed lane.
    counts = obs.get("Scan", {}).get("Counts", {})
    for key in ("Calls", "Bytes"):
        def count(label):
            return counts.get("cookie.telemetry." + label, {}).get(key, 0)
        if count("request") != count("run") + count("reuse"):
            raise ValueError("cookie proof counts do not reconcile for " + key)
    for family in ("markup", "parameter"):
        for key in ("Calls", "Bytes"):
            def bank(label):
                return counts.get("literal." + family + "." + label, {}).get(key, 0)
            if bank("request") != bank("projected") + bank("independent"):
                raise ValueError(f"{family} literal counts do not reconcile for {key}")
    visits = obs["Visits"]
    for name, total in visits.items():
        if name.endswith(views):
            if name.rsplit(".", 1)[0] not in visits:
                raise ValueError("missing operation for " + name)
            continue
        parts = [visits.get(name + view, {}) for view in views]
        for key, count in total.items():
            if sum(part.get(key, 0) for part in parts) != count:
                raise ValueError(f"view totals do not reconcile for {name}.{key}")
        unresolved = parts[-1]
        if (unresolved.get("Repeats", 0) or
                unresolved.get("Calls", 0) != total["Unidentified"]):
            raise ValueError("invalid scratch identity for " + name)
        if (total["Repeats"] > total["Calls"] - total["Unidentified"] or
                total["RepeatedBytes"] > total["SubmittedBytes"] or
                total["SearchedBytes"] > total["SubmittedBytes"]):
            raise ValueError("impossible visit counts for " + name)


def diagnose(out, source, base, args, build, run, verify, command, save):
    dep = Path(command("go", "list", "-m", "-f", "{{.Dir}}", MINI).strip())
    for mode, n in (("stages", args.stages), ("passes", int(args.passes))):
        if not n:
            continue
        binary = out / ("http-bench-" + mode)
        with tempfile.TemporaryDirectory(prefix="observe-", dir=out) as d:
            # Go may reuse cached dependency imports if the overlay points
            # into GOMODCACHE. Use a private copy of the resolved dependency.
            temp = Path(d)
            vendor = temp / "minirehs"
            shutil.copytree(dep, vendor, ignore=shutil.ignore_patterns(".git"), symlinks=True)
            mod = temp / "observer.mod"
            gomod = Path(command("go", "list", "-m", "-f", "{{.GoMod}}").strip())
            shutil.copyfile(gomod, mod)
            shutil.copyfile(gomod.with_suffix(".sum"), mod.with_suffix(".sum"))
            command("go", "mod", "edit", "-modfile=" + str(mod), f"-replace={MINI}={vendor}")
            mapping = overlay(temp, vendor, mode, args.cgo == "1")
            build(binary, "-mod=readonly",
                  "-modfile=" + str(mod), "-overlay=" + str(mapping))
        rows = []
        for i in range(n):
            row = run(binary, source, out, mode, i + 1)
            verify(row, base)
            if mode == "stages":
                validate_stages(row["Observation"])
                rows.append(row["Observation"])
            else:
                validate_passes(row["Observation"])
        if rows:
            save(out / "stages.json", summarize_stages(rows))



def setup_passes(sources):
    # The complete island observation includes activation and consumption.
    # Count retained words, actual reuse and bounded losses independently.
    ledger = (
        'var ledger ragel.LexemeWork; observer:=&w.embed.islands; '
        'priorLedger:=observer.lexemeWork; observer.lexemeWork=&ledger; '
        'defer func(){observer.lexemeWork=priorLedger;'
        'svprobe.CountWork("lexeme.projected",ledger.Words+ledger.Spaces+ledger.Decimals,ledger.ProjectedBytes);'
        'svprobe.CountWork("lexeme.consumed",ledger.UsedWords+ledger.UsedSpaces+ledger.UsedDecimals,ledger.UsedBytes);'
        'svprobe.CountWork("lexeme.index",0,ledger.IndexedBytes);'
    )
    for key in ("Words", "Spaces", "Decimals", "UsedWords", "UsedSpaces", "UsedDecimals",
                "FormUnits", "UsedFormUnits", "BorrowedFormUnits", "MappedWords", "LogicalOnly",
                "Skipped", "Overflow", "Limited", "Rejected"):
        ledger += f'svprobe.CountWork("lexeme.{key}",ledger.{key},0);'
    ledger += '}()'
    hooks = {
        "http_review": {"detectInto": "defer svprobe.Request(raw).Done()"},
        "sparse_active_v042": {
            "trySkipPreC99ZeroSignal": "defer svprobe.Field(index,raw,nil).Leave()",
            "cookieTelemetry": 'svprobe.Add("cookie.telemetry.request",len(raw))',
            "isStrictCleanTelemetryCookie": (
                'if sc == nil {svprobe.Add("cookie.telemetry.pre",len(raw))} '
                'else {svprobe.Add("cookie.telemetry.run",len(raw))}'
            ),
        },
        "http_regions": {"consume": "defer svprobe.Field(i,raw,sc.NormBytes()).Leave()"},
        "document": {"computeBytePresenceMask": 'svprobe.Visit("byte_mask",b,nil)'},
        "mr/literal_index": {"Index": 'svprobe.Visit("seek",b,p.text)'},
        "payload_scalar_proof": {
            "scalarTrackWithViews": 'svprobe.Visit("scalar_proof",raw,form)',
            "checkPercentDecodedViewCore": 'svprobe.Visit("decoded_proof",dec,form)',
        },
        "morpheme_detection": {"readView": """svprobe.Visit("local_read",raw,mode)
if o.lexemeWork!=nil {
 before:=*o.lexemeWork
 defer func(){
  l:=o.lexemeWork
  svprobe.CountWork("local.consumed",l.UsedWords+l.UsedSpaces+l.UsedDecimals-before.UsedWords-before.UsedSpaces-before.UsedDecimals,l.UsedBytes-before.UsedBytes)
  svprobe.CountWork("local.form",l.UsedFormUnits+l.BorrowedFormUnits-before.UsedFormUnits-before.BorrowedFormUnits,0)
  svprobe.Add("local.available",before.ProjectedBytes)
  svprobe.CountWork("local.unretained",before.Overflow,0)
 }()
}"""},
        "morpheme_field": {"observeIslandCore": ledger},
        "morpheme/identifier_field": {"feedField": 'svprobe.Visit("local_chunk",chunk,nil); if form.Valid() && (w.cfg.Mode==ModeQuery || w.cfg.Mode==ModeForm) {svprobe.Add("local.committed_form",len(chunk))}; if f!=nil && f.field.HasSpans() {svprobe.Add("local.projected",len(chunk))}'},
        # Requested physical length is distinct from bytes the bounded
        # parser actually accepted. The derived lane can share raw input.
        "morpheme/workspace": {"feedChunk": """svprobe.Visit("local_input",chunk,w.cfg.Mode)
phase:="local.direct"
switch {
case w.overflowOnly: phase="local.limits"
case tokens!=nil: phase="local.shared"
}
startPos,startDerived:=w.rawPos,w.Ledger.DerivedBytesDecoded
defer func(){
 n:=int(w.rawPos-startPos)
 svprobe.Add(phase,n)
 if uint64(w.Ledger.DerivedBytesDecoded)>uint64(startDerived) {
   svprobe.Add(phase+".derived",int(w.Ledger.DerivedBytesDecoded-startDerived))
 }
 if n<len(chunk) {svprobe.Add(phase+".unread",len(chunk)-n)}
}()"""},
        "mr/regions": {"MaterializeCurrent": 'svprobe.Add("region.materialize",0)'},
        "mr/zero_signal": {"beginZeroSignal": 'svprobe.Add("region.certify",n)'},
        "island_lamps_v042": {
            "checkJSONDuplicateKeysAndDepthL2": (
                'if _,shared:=words.JSONKeys(islandJSONKeys,view,jsonLayoutEsc); shared {'
                'svprobe.Add("local.keys.shared",len(view))} else {'
                'svprobe.Visit("json_keys",view,jsonLayoutEsc); svprobe.Add("local.keys.standalone",len(view))}'
            ),
            "igniteL1ASCII": 'svprobe.Visit("activation_ascii",buf,nil)',
            "igniteL1Symbols": 'svprobe.Visit("activation_dfa",raw,mode)',
        },
        "mr/stream_exec": {
            "finishRawAndDecodeStage": 'svprobe.RawStart(lv.n,startI)',
            "finishDecodedAndB64Stage": 'if sc.Stats.HasDecoded{svprobe.Add("norm.track",sc.Stats.NormLen)}',
        },
        "mr/reference": {"Read": 'svprobe.Visit("uri.reference",b,p)',
                         "ReadTail": 'svprobe.Visit("uri.tail",b,p)'},
        "mr/host_plan": {"Inspect": 'svprobe.Visit("uri.host",b,p)'},
        "mr/form_plan": {"Read": 'svprobe.Visit("form.collection",raw,p)'},
        "mr/cookie_line": {"CloseCookie": (
            'defer func(){ if len(line)==0{return}; svprobe.Visit("header.line",line,h.plan.headers); '
            'if out.ID!=0 && out.Valid {svprobe.Add("header.declared",out.NameEnd-out.NameStart)}; '
            'b:=out.Value(line); svprobe.Visit("cookie.collection",b,cookies.grammar); '
            'svprobe.Add("cookie.header",len(b)) }()'
        )},
        "mr/cookie_grammar": {"Read": 'svprobe.Visit("cookie.collection",raw,g)'},
        # Like JSON strings, Split receives the rest of the block. Only
        # committed physical lines are distinct visits. Count projected
        # value bytes separately from the frame that owns them.
        "mr/header_plan": {"split": (
            'defer func(){ if len(line)==0 {return}; svprobe.Visit("header.line",line,p); '
            'if out.ID!=0 && out.Valid {svprobe.Add("header.declared",out.NameEnd-out.NameStart)}; '
            'if out.ValueMask!=0 {svprobe.Add("header.marked",out.ValueEnd-out.ValueStart)} }()'
        )},
        "mr/http_plan": {"controlLine": (
            'defer func(){ svprobe.Add("header.control",f.ValueEnd-f.ValueStart); '
            'if c.Kind==HTTPMedia {svprobe.Visit("media.value",line[f.ValueStart:f.ValueEnd],p.media)} }()'
        )},
        "mr/json_container": {
            "Read": 'svprobe.Visit("json.container",data,p)',
            "next": ('initialPos:=r.pos; defer func(){svprobe.Add("json.advance",r.pos-initialPos)}()'),
        },
        "mr/json_container_string": {"startString": 'svprobe.Add("json.starts",0)'},
        "mr/media_plan": {"ReadInto": 'svprobe.Visit("media.value",b,p)'},
        "mr/json_string": {"read": (
            'defer func(){ n:=f.End; if f.Closed {n++}; '
            'svprobe.Visit("json.string",b[:n],p) }()'
        )},
        "http_assignment_plan": {
            "read": 'svprobe.Visit("form.independent",raw,nil)',
            "proof": 'svprobe.Add("form.wire_proof",len(raw))',
        },
        # Keep transfer spelling independent of strict rejection and
        # validation policy. Distinct plus modes may need different views.
        "mr/percent_plan": {"decode": (
            'if p!=nil {svprobe.Visit("percent_decode",src,p); '
            'svprobe.Visit("percent_spelling",src,[2]bool{p.options.PlusAsSpace,p.options.EscapedPlusAsSpace})}'
        )},
        "http_admission_text": {"projectAdmission": (
            'svprobe.Visit("admission_text",raw,p); if encoded {'
            'svprobe.Visit("percent_decode",raw,containerPlan); '
            'svprobe.Visit("percent_spelling",raw,[2]bool{})}'
        )},
        "mr/escape_plan": {"decode": 'svprobe.Visit("escape_decode",src,p)',
            "Prefix": """beforeOctet:=c.read
defer func(){
 if p==nil||p!=c.plan||len(src)!=c.length {svprobe.Add("octet.incompatible",len(src));return}
 switch {
 case c.read==beforeOctet: svprobe.Add("octet.borrow",min(len(dst),c.written))
 case beforeOctet==0: svprobe.Add("octet.first",c.read)
 default: svprobe.Add("octet.continue",c.read-beforeOctet)
 }
}()"""},
        "mr/literal_mask": {"Matches": 'svprobe.Visit("literal_plan",data,m)'},
        "mr/ascii_classifier": {
            "Classify": 'svprobe.Visit("ascii_plan",data,m)',
            "LongestPrefix": 'svprobe.Visit("prefix_plan",data,m)',
            "ClassifyWithMask": 'svprobe.Visit("ascii_plan",data,m)',
        },
        "mr/word_plan": {"Words": 'svprobe.Visit("word_cursor",data,p)'},
        "mr/record_plan": {"Read": 'svprobe.Visit("record_reader",data,p)'},
    }
    for name, funcs in hooks.items():
        for func, statement in funcs.items():
            sources[name] = inject(sources[name], func, statement)
    # Count actual readers separately from lane binding. A field can
    # match a dictionary and never enter the corresponding verifier.
    literal = inject(sources["field_literals"], "terms",
                     'svprobe.Add("literal.markup.request",len(b))')
    for at, mode in (("return matchedTerms(bits[0])", "projected"),
                     ("return d.read(b)", "independent")):
        literal = patch(literal, at, f'svprobe.Add("literal.markup.{mode}",len(b));' + at)
    sources["field_literals"] = literal
    cues = inject(sources["http_peel_cues"], "parameterFacts", """
svprobe.Add("literal.parameter.request",len(b))
if v!=nil && v.peelReady&(1<<track)!=0 {
  svprobe.Add("literal.parameter.projected",len(b))
} else {
  svprobe.Add("literal.parameter.independent",len(b))
}""")
    cues = inject(cues, "peekPeelCues", 'svprobe.Visit("parameter_dictionary",b,nil)')
    bound = "v.peelReady |= 1 << tr"
    sources["http_peel_cues"] = patch(
        cues, bound, bound + '\nsvprobe.Add("literal.parameter.bound",n)')
    # Count a committed spelling only at use. Binding a field does not
    # imply its decoder consumes every form transition (or any transition).
    at = "return c.form.value[view], width"
    sources["mr/lexeme_transport"] = patch(
        sources["mr/lexeme_transport"], at, 'svprobe.Add("local.form.reused",width)\n' + at)
    at = "x, ok := escapeOctet(b[1:])"
    sources["mr/lexeme_transport"] = patch(
        sources["mr/lexeme_transport"], at, 'svprobe.Add("local.form.decode",3)\n' + at)
    reuse = "return x == cookieTelemetryMatch"
    sources["sparse_active_v042"] = patch(
        sources["sparse_active_v042"], reuse, 'svprobe.Add("cookie.telemetry.reuse",len(raw))\n' + reuse)
    # A full contiguous ASCII string already goes through plan.read.
    # The key and incremental paths below are mutually exclusive with it.
    at = "s.jsonStringProgress, s.decoder, s.done = part.jsonStringProgress, part.decoder, part.done"
    sources["mr/json_container_string"] = patch(
        sources["mr/json_container_string"], at,
        'svprobe.Visit("json.string",b[:n],s.plan)\n' + at)
    at = "r.pos += r.num.readField(b[i:], final, r.lex, r.p.spec.Records == JSONQuotedRecord)"
    sources["mr/json_container"] = patch(
        sources["mr/json_container"], at,
        'scalarFrom:=r.pos\n' + at + '\nsvprobe.Visit("json.scalar",b[i:i+r.pos-scalarFrom],r.p.spec.Scalars)')
    # Measure only committed scalar bytes. Counting len(raw) here would
    # count the remainder of an entire JSON document for every leaf.
    sources["mr/json_scalar"] = patch(
        sources["mr/json_scalar"], "r.read(raw, true)",
        'r.read(raw, true)\nsvprobe.Visit("json.scalar",raw[:r.token.End],p)')
    s = sources["mr/stream_exec"]
    at = "newI := p.runC99RawFast(data, i, opts, sc, lv)"
    s = patch(s, at, at + "\nsvprobe.NativeAdvance(i,newI,n)")
    at = "if len(raw) > sc.Stats.BytesTotal {"
    s = patch(s, at, 'svprobe.Add("morph.materialize",min(len(raw),sc.Stats.BytesTotal))\n' + at)
    at = "allB64Fenced := bt.finish("
    s = patch(s, at, 'svprobe.Add("base64.finalize",0)\n' + at)
    sources["mr/stream_exec"] = s
    # Limit the byte counters to direct calls in SecVec's detector package.
    # Compiled recognizers, helper loops and native code have separate rows.
    pattern = re.compile(r"\bbytes\.((?:Last)?IndexByte)\(")
    for file in sorted(ROOT.glob("*.go")):
        if file.name.endswith("_test.go"):
            continue
        text = sources.get(file.stem) or file.read_text(encoding="utf8")
        if not pattern.search(text):
            continue
        body = []
        fn = ""
        for line in text.splitlines(keepends=True):
            decl = re.match(r"func (?:\([^\n]*?\) )?(\w+)\(", line)
            if decl:
                fn = decl.group(1)
            if not line.lstrip().startswith("//"):
                line = pattern.sub(r'svprobe.\1("' + file.stem + '.' + fn + '",', line)
            body.append(line)
        replacement = "".join(body)
        if text == replacement:
            continue
        if not re.search(r"\bbytes\.", re.sub(r"//.*", "", replacement)):
            replacement = re.sub(r'^(\s*(?:import )?)"bytes"', r'\1_ "bytes"', replacement, flags=re.M)
        sources[file.stem] = replacement


def summarize_stages(rows):
    """Check deterministic counts before reporting component medians."""
    first = rows[0]
    timings = {}
    for row in rows:
        if row["Counts"] != first["Counts"] or set(row["Timings"]) != set(first["Timings"]):
            raise ValueError("stage coverage changed between traversals")
    for name, sample in first["Timings"].items():
        timing = {}
        for key in ("Calls", "InputBytes"):
            if any(row["Timings"][name][key] != sample[key] for row in rows):
                raise ValueError(f"{name} {key} changed between traversals")
            timing[key] = sample[key]
        for key in ("SelfNs", "InclusiveNs"):
            timing[key] = statistics.median(row["Timings"][name][key] for row in rows)
        timings[name] = timing
    return {"Runs": len(rows), "MedianTimings": timings, "Counts": first["Counts"]}
