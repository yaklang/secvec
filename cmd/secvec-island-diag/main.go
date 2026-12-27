// Command secvec-island-diag is the permanent white-box grammar-island
// diagnostic, three-stage FN/FP auto-attribution, and batch corpus dry-fire /
// L0–L4 funnel / ForceAllLampsLit differential oracle CLI for SecVec.
//
// Modes:
//
//  1. Single-sample FN/FP diagnosis:
//     go run -tags minirehs_regions ./cmd/secvec-island-diag -payload "1' OR 1=1--" -mode query -expect sqli
//     go run -tags minirehs_regions ./cmd/secvec-island-diag -http-raw ./req.http -expect benign
//     go run -tags minirehs_regions ./cmd/secvec-island-diag -http-b64 "R0VUIC8..." -expect ssti -json
//
//  2. Batch corpus frequency, dry-fire rate, L0–L4 funnel & ForceAllLampsLit oracle:
//     go run -tags minirehs_regions ./cmd/secvec-island-diag -batch ./wcp.frame -format framed -verify-oracle -compare-legacy
package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

func parseInputMode(s string) morpheme.InputMode {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "query":
		return morpheme.ModeQuery
	case "form":
		return morpheme.ModeForm
	case "json":
		return morpheme.ModeJSON
	case "http", "http_field":
		return morpheme.ModeHTTPField
	default:
		return morpheme.ModePayload
	}
}

func main() {
	payloadFlag := flag.String("payload", "", "Single payload string to diagnose")
	payloadFile := flag.String("payload-file", "", "Path to single payload file to diagnose")
	modeFlag := flag.String("mode", "payload", "Payload input mode: payload, query, form, json")
	httpRawFile := flag.String("http-raw", "", "Path to raw HTTP/1.x request file to diagnose")
	httpB64 := flag.String("http-b64", "", "Base64-encoded raw HTTP/1.x request to diagnose")
	expectFlag := flag.String("expect", "", "Expected verdict/family: benign, attack, sqli, xss, cmdi, ssti, etc.")
	batchFile := flag.String("batch", "", "Batch HTTP corpus path (.frame or .jsonl; '-' for stdin)")
	formatFlag := flag.String("format", "framed", "Batch corpus format: framed or jsonl")
	verifyOracle := flag.Bool("verify-oracle", false, "Run ForceAllLampsLit zero-miss differential oracle in batch mode")
	compareLegacy := flag.Bool("compare-legacy", false, "Compare L0–L4 lamp dry-fire rates against legacy scattered islandGate")
	jsonOut := flag.String("json-out", "", "Write JSON report to file path")
	mdOut := flag.String("md-out", "", "Write Markdown report to file path")
	asJSON := flag.Bool("json", false, "Print JSON to stdout instead of Markdown")
	wire := flag.Bool("wire-message", false, "Require one complete HTTP/1 wire message for both HTTP passes")
	flag.Parse()
	framing := secvec.HTTPFramingOptions{WireMessage: *wire}

	if *batchFile != "" {
		in := os.Stdin
		if *batchFile != "-" {
			f, err := os.Open(*batchFile)
			if err != nil {
				fmt.Fprintf(os.Stderr, "open batch file: %v\n", err)
				os.Exit(1)
			}
			defer f.Close()
			in = f
		}
		rep, err := secvec.ProfileHTTPIslandCorpusWithFraming(in, *formatFlag, *verifyOracle, *compareLegacy, framing)
		if err != nil {
			fmt.Fprintf(os.Stderr, "batch profile error: %v\n", err)
			os.Exit(1)
		}
		jb, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "marshal json: %v\n", err)
			os.Exit(1)
		}
		md := rep.FormatMarkdown()
		if *jsonOut != "" {
			if err := os.WriteFile(*jsonOut, append(jb, '\n'), 0644); err != nil {
				fmt.Fprintf(os.Stderr, "write json-out: %v\n", err)
				os.Exit(1)
			}
		}
		if *mdOut != "" {
			if err := os.WriteFile(*mdOut, []byte(md), 0644); err != nil {
				fmt.Fprintf(os.Stderr, "write md-out: %v\n", err)
				os.Exit(1)
			}
		}
		if *asJSON {
			os.Stdout.Write(append(jb, '\n'))
		} else {
			os.Stdout.WriteString(md)
		}
		if *verifyOracle && rep.DarkLampBugs > 0 {
			os.Exit(2)
		}
		return
	}

	var rep secvec.IslandSingleDiagReport
	var err error
	switch {
	case *httpRawFile != "":
		raw, rerr := os.ReadFile(*httpRawFile)
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "read http-raw: %v\n", rerr)
			os.Exit(1)
		}
		rep, err = secvec.DiagnoseHTTPIslandsWithFraming(raw, *expectFlag, framing)
	case *httpB64 != "":
		raw, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(*httpB64))
		if derr != nil {
			fmt.Fprintf(os.Stderr, "decode http-b64: %v\n", derr)
			os.Exit(1)
		}
		rep, err = secvec.DiagnoseHTTPIslandsWithFraming(raw, *expectFlag, framing)
	case *payloadFile != "":
		raw, rerr := os.ReadFile(*payloadFile)
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "read payload-file: %v\n", rerr)
			os.Exit(1)
		}
		rep, err = secvec.DiagnosePayloadIslands(raw, parseInputMode(*modeFlag), *expectFlag)
	case *payloadFlag != "":
		rep, err = secvec.DiagnosePayloadIslands([]byte(*payloadFlag), parseInputMode(*modeFlag), *expectFlag)
	default:
		fmt.Fprintln(os.Stderr, "secvec-island-diag: specify -payload, -payload-file, -http-raw, -http-b64, or -batch")
		flag.Usage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "diagnose error: %v\n", err)
		os.Exit(1)
	}
	jb, _ := json.MarshalIndent(rep, "", "  ")
	md := rep.FormatMarkdown()
	if *jsonOut != "" {
		_ = os.WriteFile(*jsonOut, append(jb, '\n'), 0644)
	}
	if *mdOut != "" {
		_ = os.WriteFile(*mdOut, []byte(md), 0644)
	}
	if *asJSON {
		os.Stdout.Write(append(jb, '\n'))
	} else {
		os.Stdout.WriteString(md)
	}
}
