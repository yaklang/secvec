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


def validate_overlap(report):
    """Reconcile independent walks without summing alternate projections."""
    fields, by_role, wire = report["Fields"], report["ByRoleView"], report["Wire"]
    stages = [wire[name] for name in ("Protocol", "Field", "Combined")]
    keys = ("Groups", "Intervals", "LogicalBytes", "UnionBytes",
            "SameOperatorExtraBytes", "CrossOperatorExtraBytes", "MultiOperatorBytes")
    for c in [fields, *by_role.values(), *stages]:
        length, union = c["LogicalBytes"], c["UnionBytes"]
        if (any(c[k] < 0 for k in keys) or
                length != union + c["SameOperatorExtraBytes"] + c["CrossOperatorExtraBytes"] or
                c["MultiOperatorBytes"] > min(union, c["CrossOperatorExtraBytes"]) or
                bool(c["MultiOperatorBytes"]) != bool(c["CrossOperatorExtraBytes"]) or
                not c["Groups"] <= min(c["Intervals"], union) or c["Intervals"] > length or
                bool(length) != bool(union) or bool(length) != bool(c["Groups"])):
            raise ValueError("invalid walk coverage")
        if c["Intensity"] != (length / union if union else None):
            raise ValueError("invalid walk intensity")
    for key in keys:
        if fields[key] != sum(c[key] for c in by_role.values()):
            raise ValueError("role/view partition does not reconcile for " + key)

    protocol, field, both = stages
    intersection = wire["IntersectionBytes"]
    if (not 0 <= intersection <= min(protocol["UnionBytes"], field["UnionBytes"]) or
            both["UnionBytes"] + intersection != protocol["UnionBytes"] + field["UnionBytes"] or
            both["UnionBytes"] > wire["InputBytes"] or
            not max(protocol["Groups"], field["Groups"]) <= both["Groups"] <= wire["Messages"] or
            any(both[k] != protocol[k]+field[k] for k in ("LogicalBytes", "Intervals"))):
        raise ValueError("wire overlap does not reconcile")
    raw = sum(c["LogicalBytes"] for k, c in by_role.items() if k.endswith(".raw"))
    if wire["DetachedRawBytes"] < 0 or raw != field["LogicalBytes"] + wire["DetachedRawBytes"]:
        raise ValueError("raw field attribution does not reconcile")
    for table in ("Measured", "Excluded"):
        for key, row in report[table].items():
            if row["Calls"] <= 0 or row["Bytes"] < 0:
                raise ValueError("invalid walk counts for " + key)
            if table == "Measured" and (row["Calls"] > row["Bytes"] or
                                        not key.endswith((".prefix", ".suffix", ".sparse"))):
                raise ValueError("invalid measured walk for " + key)
    measured = sum(row["Bytes"] for row in report["Measured"].values())
    if measured != fields["LogicalBytes"] + protocol["LogicalBytes"]:
        raise ValueError("walk totals do not reconcile")


def validate_passes(obs):
    # The wire, field, normalized and scratch views must partition each
    # operation. A scratch slice has no identity for a repeated visit.
    views = (".wire", ".raw", ".norm", ".b64", ".percent", ".form", ".json", ".unresolved")
    counts = obs.get("Scan", {}).get("Counts", {})
    if "Overlap" in obs:  # Older saved reports did not have the interval ledger.
        validate_overlap(obs["Overlap"])
        excluded = obs["Overlap"]["Excluded"]
        for name in ("raw.go", "raw.native"):
            if (counts.get(name + "_committed", {}).get("Bytes", 0) !=
                    excluded.get(name + ".committed", {}).get("Bytes", 0)):
                raise ValueError("walk commits do not reconcile for " + name)
    # Every post-scan request either computes the proof or reuses the
    # field-local answer. Pre-scan observations have no committed lane.
    for key in ("Calls", "Bytes"):
        def count(label):
            return counts.get("cookie.telemetry." + label, {}).get(key, 0)
        if count("request") != count("run") + count("reuse"):
            raise ValueError("cookie proof counts do not reconcile for " + key)
    for family in ("markup", "endpoint", "archive", "parameter", "other"):
        for key in ("Calls", "Bytes"):
            def bank(label):
                return counts.get("literal." + family + "." + label, {}).get(key, 0)
            if bank("request") != bank("projected") + bank("independent"):
                raise ValueError(f"{family} literal counts do not reconcile for {key}")
    if "raw.input" in counts:
        def amount(label):
            return counts.get("raw." + label, {}).get("Bytes", 0)
        if amount("input") != amount("native_committed") + amount("go_committed"):
            raise ValueError("raw input commits do not reconcile")
        if amount("native_committed") != (amount("initial_native_committed")
                                          + amount("native_continuation") + amount("native_from_zero")):
            raise ValueError("raw native commits do not reconcile")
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
                total["RepeatedSearchedBytes"] > total["SearchedBytes"] or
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
                if "Overlap" not in row["Observation"]:
                    raise ValueError("missing interval ledger")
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
        "http_flow": {"dissectHTTP": 'defer svprobe.Enter("protocol").Leave()'},
        "sparse_active_v042": {
            "trySkipPreC99ZeroSignal": "defer svprobe.Field(index,raw,nil).Leave(); svprobe.Role(w.probeRole(index),`pre`)",
            "cookieTelemetry": 'svprobe.Add("cookie.telemetry.request",len(raw))',
            "isStrictCleanTelemetryCookie": (
                'if sc == nil {svprobe.Add("cookie.telemetry.pre",len(raw))} '
                'else {svprobe.Add("cookie.telemetry.run",len(raw))}'
            ),
        },
        "http_regions": {"consume": "defer svprobe.Tracks(i,raw,sc.NormBytes(),sc.B64Bytes()).Leave(); svprobe.Role(w.probeRole(i),`field`)"},
        "document": {"computeBytePresenceMask": 'svprobe.Extent("byte_mask",b,nil,len(b))'},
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
            "igniteL1ASCII": 'svprobe.Visit("activation_ascii",buf,nil);svprobe.Unknown("activation_ascii",len(buf))',
            "igniteL1Symbols": 'svprobe.Visit("activation_dfa",raw,mode);svprobe.Unknown("activation_dfa",len(raw))',
        },
        "mr/stream_exec": {
            "finishRawAndDecodeStage": 'svprobe.RawStart(lv.n,startI)',
            "finishDecodedAndB64Stage": (
                'if sc.Stats.HasDecoded {svprobe.Add("norm.track",sc.Stats.NormLen); '
                'svprobe.Committed("norm.track",sc.Stats.NormLen)}'
            ),
        },
        "mr/reference": {"Read": 'svprobe.Visit("uri.reference",b,p)',
                         "ReadTail": 'svprobe.Visit("uri.tail",b,p)'},
        "mr/host_plan": {"Inspect": 'svprobe.Visit("uri.host",b,p)'},
        "mr/form_plan": {"Read": 'svprobe.Visit("form.collection",raw,p)'},
        "mr/cookie_line": {"CloseCookie": (
            'defer func(){ if len(line)==0{return}; svprobe.Prefix("header.frame",data,len(data)-len(rest)); '
            'svprobe.Visit("header.line",line,h.plan.headers); '
            'if out.ID!=0 && out.Valid {svprobe.Add("header.declared",out.NameEnd-out.NameStart)}; '
            'b:=out.Value(line); svprobe.Visit("cookie.collection",b,cookies.grammar); '
            'svprobe.Add("cookie.header",len(b)) }()'
        )},
        "mr/cookie_grammar": {"Read": 'svprobe.Visit("cookie.collection",raw,g)'},
        # Like JSON strings, Split receives the rest of the block. Only
        # committed physical lines are distinct visits. Count projected
        # value bytes separately from the frame that owns them.
        "mr/header_plan": {"split": (
            'defer func(){ if line!=nil {svprobe.Prefix("header.frame",data,len(data)-len(rest))}; '
            'if len(line)==0 {return}; svprobe.Visit("header.line",line,p); '
            'if out.ID!=0 && out.Valid {svprobe.Add("header.declared",out.NameEnd-out.NameStart)}; '
            'if out.ValueMask!=0 {svprobe.Add("header.marked",out.ValueEnd-out.ValueStart)} }()'
        )},
        "mr/http_plan": {"controlLine": (
            'defer func(){ svprobe.Add("header.control",f.ValueEnd-f.ValueStart); '
            'if c.Kind==HTTPMedia {svprobe.Visit("media.value",line[f.ValueStart:f.ValueEnd],p.media)} }()'
        )},
        "mr/json_container": {
            "Read": 'svprobe.Visit("json.container",data,p)',
            "next": (
                'initialPos:=r.pos; defer func(){svprobe.Add("json.advance",r.pos-initialPos); '
                'svprobe.Committed("json.advance",r.pos-initialPos)}()'
            ),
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
    sources["field_literals"] = dictionary_visits(sources["field_literals"])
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
    track_field_work(sources)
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


def dictionary_visits(source):
    literal = inject(source, "maskedTerms", """
probeName:="literal.other."
switch d.LiteralMask {
case markupTerms.LiteralMask: probeName="literal.markup."
case endpointTerms.LiteralMask: probeName="literal.endpoint."
case archiveTerms.LiteralMask: probeName="literal.archive."
}
svprobe.Add(probeName+"request",len(b))""")
    for at, mode in (("return matchedTerms(bits[0])", "projected"),
                     ("lo, _ := d.MatchesMasked(b, mask)", "independent")):
        literal = patch(literal, at, f'svprobe.Add(probeName+"{mode}",len(b));' + at)
    return literal


def track_field_work(sources):
    """Check physical cursor continuity and attribute logical work to its input view."""
    sources["http_regions"] += """
func (w *HTTPRegionWorkspace) probeRole(i int) string {
 if i<0 || i>=len(w.frame.batch.slots) {return "other"}
 m:=&w.views.fields[i]
 if m.identifier {return "key"}
 if m.component==httpPair {return "pair"}
 switch w.frame.batch.slots[i].loc {
 case LocCookie:return "cookie"
 case LocQuery:return "query"
 case LocHeader:return "header"
 case LocBody:
  switch m.container {
  case httpJSON:return "json"
  case httpForm:return "form"
  case httpMultipart:return "multipart"
  }
  return "body"
 case LocPath:return "path"
 }
 return "other"
}
"""
    for file, name, phase in (("http_behavior", "completeArgument", "argument"),
                              ("http_arena_dispatch", "captureBehaviorMasked", "behavior"),
                              ("sparse_active_v042", "trySkipPostC99ZeroSignal", "post"),
                              ("morpheme_field", "observeIslandCore", "island")):
        sources[file] = inject(sources[file], name, f'defer svprobe.Enter("{phase}").Leave()')
    code = sources["mr/stream_exec"]
    code = patch(code, "svprobe.RawStart(lv.n,startI)",
                 "cursorProbe:=svprobe.RawLane(lv.n,startI); defer cursorProbe.Finish()")
    code = patch(code, "svprobe.NativeAdvance(i,newI,n)", "cursorProbe.Native(i,newI)")
    prefix = "advanced := p.plainPrefix("
    code = patch(code, prefix, "beginProbe:=i\n" + prefix)
    code = patch(code, "i = advanced", "cursorProbe.Go(beginProbe,advanced)\n i = advanced")
    boundary = "b := data[i]\n\t\t\tlv.rawTrimAcc.step(i, b)\n\t\t\tif observers {"
    code = patch(code, boundary, "cursorProbe.Go(i,i+1)\n" + boundary)
    # A request to materialize is distinct from the actual dual-track
    # summary construction. No byte extent is claimed for an early exit.
    code = inject(code, "EnsureMorpheme", """if sc!=nil && p!=nil && sc.MorphemeReady() {
 svprobe.Add("summary.reused",min(len(raw),sc.Stats.BytesTotal))
}""")
    start = code.index('svprobe.Add("morph.materialize",')
    pos = code.index("if p.hasC99Fast()", start, code.index("\n}", start))
    code = code[:pos] + '''svprobe.Visit("summary.build",raw,p)
svprobe.Visit("summary.build",sc.NormBytes(),p)
svprobe.Unknown("summary.raw",len(raw))
svprobe.Unknown("summary.norm",len(sc.NormBytes()))
''' + code[pos:]
    sources["mr/stream_exec"] = code

    # Register only views owned by this field's projection, never the
    # scratch provided to a standalone decoder. Failed decodes are not views.
    code = sources["field_projections"]
    entry = "slot := &v.lane[i]"
    code = patch(code, entry, entry + "\nbuiltProbe:=false")
    entry = "v.used[i] = max(v.used[i], len(raw))"
    code = patch(code, entry, "builtProbe=true\n" + entry)
    for entry in ("if b, m, ok, known := slot.Read(accept); known {",
                  "if b, m, ok, known := v.kept[i].Read(accept); known {",
                  "b, m, ok, _ := v.kept[i].Read(accept)"):
        code = patch(code, entry, entry + """
 if ok {
  kind:=svprobe.Percent
  if form {kind=svprobe.Form}
  svprobe.Bind(kind,accept,raw,b)
  if builtProbe {svprobe.Add("spell.projected",len(b))} else {svprobe.Add("spell.reused",len(b))}
 }""")
    entry = "v.kept[i] = slot.ExpandNUL(v.expanded[i])"
    code = patch(code, entry, "builtProbe=true\n" + entry)
    entry = "return out[:v.jsonSize:v.jsonSize], v.jsonTags, v.jsonOK"
    code = patch(code, entry, """
 if v.jsonOK {svprobe.Bind(svprobe.JSON,jsonFieldPlan,raw,out[:v.jsonSize])}
 """ + entry)
    sources["field_projections"] = code

    code = sources["mr/percent_plan"]
    entry = "v.data, v.mask, v.ok, v.valid = b, sc.Stats.NormByteMask, true, true"
    code = patch(code, entry, 'svprobe.Add("percent.borrow",len(b))\n' + entry)
    # A failing percent trigger is inspected. The two following symbols
    # are charged only when they form part of a complete escape.
    code = inject(code, "decode", """readProbe:=0
defer func(){svprobe.Extent("percent.consume",src,p,readProbe)}()""")
    entry = "x := p.literal[src[i]]"
    code = patch(code, entry, "readProbe=i+1\n" + entry)
    entry = "x = p.escaped[code]"
    code = patch(code, entry, "readProbe=i+3\n"+entry)
    sources["mr/percent_plan"] = code

    code = sources["mr/escape_plan"]
    sig = "func (p *EscapePlan) decode(dst, src []byte, seen *[4]uint64, reduce *octetReduction, base int) ([]byte, uint8, bool, int) {"
    code = patch(code, sig, sig.split(") (")[0]+''') (outProbe []byte,tagsProbe uint8,okProbe bool,endProbe int) {
 defer func(){svprobe.Extent("escape.consume",src,p,endProbe)}()''')
    sources["mr/escape_plan"] = code
    # Region outputs run before the compatibility visitor. Attribute the
    # derived reader to its logical field instead of the wire parser.
    output = sources["mr/region_output"]
    at = "if b.active || s.visit == nil {"
    output = patch(output, at, at + """
  outerProbe:=svprobe.Tracks(index,data,sc.NormBytes(),sc.B64Bytes())
  roleProbe:="cookie"
  switch b.field.Role {case 17:roleProbe="key";case 18:roleProbe="pair";case 19:roleProbe="orphan"}
  svprobe.Role(roleProbe,"output")
  svprobe.Add("output."+roleProbe,len(data))""")
    at = "if resolved || b.exclusive || s.visit == nil {"
    sources["mr/region_output"] = patch(output, at, 'if resolved {svprobe.Add("output.resolved."+roleProbe,len(data))}\nouterProbe.Leave()\n'+at)
    sources["mr/lexical_output"] = inject(sources["mr/lexical_output"], "ReadWithMask",
        'svprobe.Extent("lexical.independent",src,p,len(src))')
    at = "p = *f.record"
    source = patch(sources["field_record"], at, 'svprobe.Add("record.committed",len(b))\n' + at)
    at = "p = f.independentRecord(b, m)"
    source = patch(source, at, 'svprobe.Add("record.private",len(b))\n' + at)
    at = "f.record = &v.records[1]"
    assert source.count(at) == 2
    source = source.replace(at, 'svprobe.Add("record.sameView",len(data))\n' + at, 1)
    pos = source.rfind(at)
    source = source[:pos] + 'svprobe.Add("record.sameFold",len(data))\n' + source[pos:]
    at = "v.layerDone |= 1 << k"
    source = patch(source, at, 'svprobe.Add("record.layerCommit",len(data))\n' + at)
    at = "f.record = &v.layerRecords[k]"
    source = patch(source, at, 'svprobe.Add("record.layerUse",len(data))\n' + at)
    sources["field_record"] = source

    track_readers(sources)
    sources["mr/literal_index"] = track_folded_search(sources["mr/literal_index"])
    # Bounds used by a complete track do not traverse its backing bytes.
    # Only actual, possibly disjoint windows of private views are charged.
    sources["mr/literal_bounds"] = inject(sources["mr/literal_bounds"], "read",
        'svprobe.Extent("literal.margins",src,p,len(src))')
    sources["field_literals"] = patch(sources["field_literals"],"if m, ok := f.source.Bounds(plan); ok {",
        'if m, ok := f.source.Bounds(plan); ok {'+'\nsvprobe.Add("literal.margins.reuse",len(full))')

    code = sources["morpheme/workspace"]
    at = "svprobe.Add(phase,n)"
    code = patch(code, at, at + """
 svprobe.CommittedExtent("local.reduce",chunk,struct{Config Config;Phase string;Start int}{w.cfg,phase,int(startPos)},n)""")
    sources["morpheme/workspace"] = code


def track_readers(sources):
    """Meter only the loop that owns a walk, not projections or wrapper calls."""
    # SplitStartPath can fall through to StartReader.Next. The two borrowed
    # entry points below are mutually exclusive; neither charges Next again.
    for file, expression, source in (
            ("mr/start_path", "r.NextPath(data, true, out, path)", "data"),
            ("mr/http_start", "r.Next(b, true, out)", "b")):
        sources[file] = patch(sources[file], "_, _, _ = " + expression,
                              f'usedProbe,_,_:={expression}\nsvprobe.Prefix("message.start",{source},usedProbe)')
    sources["mr/word_reduction"] = inject(sources["mr/word_reduction"], "Feed",
        'beforeProbe:=s.Read;defer func(){svprobe.Extent("word.reduce",chunk,s.reduction,s.Read-beforeProbe)}()')
    sources["mr/effect_plan"] = inject(sources["mr/effect_plan"], "Project",
        'if p!=nil&&sc!=nil{svprobe.Add("effects.group",sc.Stats.BytesTotal)}')
    at = "r.step, fit = cookieOutputStepWithTransforms(out, r.effects, m.cookieContext(), w.decodeLimit(), t, hasT)"
    sources["http_cookie_output"] = patch(sources["http_cookie_output"], at, at+'''
 switch r.step.Stage {
 case fielddecision.FieldUnbound:svprobe.Add("route.unbound",out.Width())
 case fielddecision.FieldProject:svprobe.Add("route.project",out.Width())
 case fielddecision.FieldInspect:svprobe.Add("route.inspect",out.Width())
 case fielddecision.FieldSettled:svprobe.Add("route.settled",out.Width())
 }''')
    # The wire Cookie cursor shares a physical line with header.split.
    # Only CloseCookie owns its range. Detached cursors read independently.
    at = "func (c *CookieBatch) Next(out *CookieEvent, names *CookieNames, extra bool) bool {"
    sources["mr/cookie_grammar"] = patch(sources["mr/cookie_grammar"], at, at+"""
if !c.InHeader() {
 fromProbe:=c.cursor.pos
 defer func(){svprobe.Prefix("cookie.frame",c.cursor.data[fromProbe:],c.cursor.pos-fromProbe)}()
}""")
    # A secondary spelling is a physical reader. A declared value bound
    # to its owner only checks the ready bit and consumes no bytes.
    sources["mr/cookie_window_plan"] = inject(sources["mr/cookie_window_plan"], "ProjectSpelling",
        'svprobe.Extent("cookie.spelling",data,g,len(data))')
    sources["http_field_plan"] = inject(sources["http_field_plan"], "cookieWireForm",
        'if m.wireForm==0 {svprobe.Add("cookie.wire.read",len(raw))} else {svprobe.Add("cookie.wire.reuse",len(raw))}')
    sources["http_field_plan"] = inject(sources["http_field_plan"], "decodedCookieToken",
        'if cookieTokenAlphabet(n,mask) { if flags&formChecked!=0 {svprobe.Add("cookie.normalized.reuse",n)} else {svprobe.Add("cookie.normalized.unbound",n)} }')
    # One selected byte per window transition, irrespective of the distance
    # between positions. Report the actual interval, never the full prefix.
    at = "x.consume(p, data[x.next])"
    sources["mr/field_window_plan"] = patch(sources["mr/field_window_plan"], at,
        'svprobe.Extent("fixed.position",data[x.next:x.next+1],p,1)'+chr(10)+at)
    # Every key/value branch reads through the committed delimiter. Account
    # here once, including both streaming and contiguous adapters.
    sources["mr/form_stream"] = inject(sources["mr/form_stream"], "read", """
fromProbe:=c.pos
defer func(){svprobe.Prefix("form.frame",raw,c.pos-fromProbe)}()""")

    # TextReader.Feed validates its state first, then walks the whole
    # chunk. Its mask, grammar, words and optional percent layer are fused.
    at = "s.RawBytes += len(chunk)"
    sources["mr/text_plan"] = patch(sources["mr/text_plan"], at,
                                     at+'\nsvprobe.Prefix("text.feed",chunk,len(chunk))')

    # The root-only IndexByte and the one-byte transition share a cursor.
    # A miss inspects the tail; a too-short tail is not inspected.
    code = sources["mr/literal_mask"]
    at = "if m.single >= 0 {"
    code = patch(code, at, at + """
 inputProbe,missProbe:=data,false
 defer func(){
  n:=len(inputProbe)-len(data)
  if missProbe {n=len(inputProbe)}
  svprobe.Prefix("literal.dfa",inputProbe,n)
 }()""")
    code = patch(code, "if i < 0 {", "if i < 0 {missProbe=true")
    at = "if p := m.packed; p != nil {"
    code = patch(code, at, '''if view,ok:=any(data).([]byte);ok {
 svprobe.Extent("literal.dfa",view,m,len(view))
} else {svprobe.Unidentified("literal.string",len(data))}
''' + at)
    code = inject(code, "Observe", 'svprobe.Prefix("literal.observe",chunk,len(chunk))')
    at = "if len(data) > m.maxLen {"
    sources["mr/literal_mask"] = patch(
        code, at, 'svprobe.Suffix("literal.terminal",data,min(len(data),m.maxLen))\n'+at)

    # Classify consumes a scalar prefix and optionally whole four-byte
    # groups, including the group that reaches a dead state. Keep this a
    # single walk. The other entry points either stop on a dead byte or
    # produce an additional fact in the same complete traversal.
    code = sources["mr/ascii_classifier"]
    at = "for _, c := range data[:start] {"
    code = patch(code, at, "for iProbe, c := range data[:start] {")
    at = "if state == 0 {\n\t\t\treturn 0"
    code = patch(code, at, 'if state == 0 {\nsvprobe.Prefix("ascii.classify",data,iProbe+1)\nreturn 0')
    at = "state = m.blocks.advance(state, data[start:])\n\t}"
    code = patch(code, at, """state = m.blocks.advance(state, data[start:], data)
 } else {svprobe.Prefix("ascii.classify",data,start)}""")
    blocks = sources["mr/ascii_classifier_plan"]
    blocks = patch(blocks, "advance(state uint16, data []byte) uint16 {",
                   "advance(state uint16, data, inputProbe []byte) uint16 {")
    at = "row := state * q.stride"
    sources["mr/ascii_classifier_plan"] = patch(blocks, at, at+"""
 defer func(){
  n:=len(inputProbe)-len(data)
  if row==0 {n+=4}
  svprobe.Prefix("ascii.classify",inputProbe,n)
 }()""")
    code = inject(code, "ClassifyWithMask", 'svprobe.Prefix("ascii.mask",data,len(data))')
    at = "a, z := uint16(1), uint16(1)"
    code = patch(code, at, 'svprobe.Prefix("ascii.opaque",data,len(data))\n'+at)
    at = "bits = m.output[state]"
    code = patch(code, at, at+"""
 readProbe:=len(data)
 defer func(){svprobe.Prefix("ascii.longest",data,readProbe)}()""")
    at = "if state == 0 {\n\t\t\tbreak"
    sources["mr/ascii_classifier"] = patch(code, at, "if state == 0 {\nreadProbe=i+1\nbreak")


def track_folded_search(code):
    # The match end is not a read frontier. Anchor misses skip both ends;
    # the first/last vector loads can have a gap or extend beyond a hit.
    code = inject(code, "CompileFoldedLiteral", 'svprobe.Add("literal.compiled",len(text))')
    # Preserve the existing seek selector, including calls too short for
    # a candidate. Do not also charge a hypothetical literal.prefix.
    code = inject(code, "Index", """
 var searchProbe svprobe.Search
 defer searchProbe.Finish("seek",b,p.text)""")
    at = "next := bytes.IndexByte(b[pos+k:end+k], p.text[k])"
    code = patch(code, at, at+"""
 stopProbe:=end+k
 if next>=0 {stopProbe=pos+k+next+1}
 searchProbe.Range(pos+k,stopProbe)""")
    at = "d := (a ^ first) | (z ^ last)"
    code = patch(code, at, """searchProbe.Range(pos,pos+8)
 searchProbe.Range(pos+n-1,pos+n+7)
 """+at)
    for pos, expected in (("pos", 2), ("i", 1)):
        at = f"p.matches(b[{pos} : {pos}+n])"
        if code.count(at) != expected:
            raise ValueError("unexpected folded literal comparison")
        code = code.replace(at, at[:-1]+f", &searchProbe, {pos})")
    code = patch(code, "func (p FoldedLiteral) matches(b []byte) bool {",
                 "func (p FoldedLiteral) matches(b []byte, walk *svprobe.Search, at int) bool {")
    for subscript in ("0", "len(b)-1", "i"):
        code = patch(code, f"asciiLowerLUT[b[{subscript}]]",
                     f"asciiLowerLUT[b[walk.Index(at,{subscript})]]")
    return code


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
