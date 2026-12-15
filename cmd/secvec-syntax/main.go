// Command secvec-syntax emits source-free local syntax projections over
// secvec.corpus.v1 frames for offline differential tests.
// The caller supplies the language mask independently of the labels.
// Only coordinates and aggregates leave this process.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"unsafe"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/offline"
)

var roleNames = []string{"unknown", "keyword", "identifier", "literal", "operator", "delimiter", "expression", "clause", "comment", "call", "member", "tag_name", "tag_open", "tag_close", "element", "attribute_name", "attribute_value", "text", "property", "value", "declaration", "selector", "key", "object", "array", "recovery", "reference", "statement", "term", "argument", "arguments", "parameter", "attribute", "quoted_attribute_value", "tag_empty", "pair", "string_content", "escape", "entity", "raw_text", "script_element", "style_element", "content", "block", "rule", "syntax", "cdata", "doctype", "matcher", "duration", "grouping"}

type observation struct {
	ID            uint32               `json:"id"`
	SHA           string               `json:"sha256"`
	Summary       *ragel.SyntaxSummary `json:"summary"`
	Events        [][5]uint32          `json:"events,omitempty"`
	Dropped       bool                 `json:"event_limit,omitempty"`
	Field         *projection          `json:"field,omitempty"`
	Normalized    *ragel.SyntaxSummary `json:"normalized,omitempty"`
	NormalizedSHA string               `json:"normalized_sha256,omitempty"`
	Base64        *ragel.SyntaxSummary `json:"base64,omitempty"`
	Base64SHA     string               `json:"base64_sha256,omitempty"`
	Inner         *ragel.InnerSummary  `json:"inner,omitempty"`
	FieldInner    *ragel.InnerSummary  `json:"field_inner,omitempty"`
	NormInner     *ragel.InnerSummary  `json:"normalized_inner,omitempty"`
	Base64Inner   *ragel.InnerSummary  `json:"base64_inner,omitempty"`
	SQL           *sqlProjection       `json:"sql_relations,omitempty"`
	FieldSQL      *sqlProjection       `json:"field_sql_relations,omitempty"`
	NormSQL       *sqlProjection       `json:"normalized_sql_relations,omitempty"`
	Base64SQL     *sqlProjection       `json:"base64_sql_relations,omitempty"`
	HTML          *htmlProjection      `json:"html_attributes,omitempty"`
	FieldHTML     *htmlProjection      `json:"field_html_attributes,omitempty"`
	NormHTML      *htmlProjection      `json:"normalized_html_attributes,omitempty"`
	Base64HTML    *htmlProjection      `json:"base64_html_attributes,omitempty"`
}

type config struct {
	opts          ragel.SyntaxOptions
	chunk, events int
	backend       string
}

func (c config) run(in io.Reader, out io.Writer) error {
	if c.chunk <= 0 || c.chunk > 1<<20 || c.events < 0 || c.events > 1<<17 {
		return fmt.Errorf("invalid observation budget")
	}
	if c.backend == "stream" || c.backend == "pure" {
		if c.events != 0 {
			return fmt.Errorf("event tape requires the incremental backend")
		}
		return c.stream(in, out)
	}
	if c.backend != "incremental" {
		return fmt.Errorf("unknown backend")
	}
	var tape [][5]uint32
	var observe func(ragel.SyntaxEvent)
	if c.events > 0 {
		observe = func(e ragel.SyntaxEvent) {
			if len(tape) < c.events {
				tape = append(tape, [5]uint32{uint32(e.Language), uint32(e.Role), e.From, e.To, uint32(e.Depth)})
			}
		}
	}
	s, err := ragel.NewSyntaxState(c.opts, observe)
	if err != nil {
		return err
	}
	buf := make([]byte, c.chunk)
	var header [9]byte
	enc := json.NewEncoder(out)
	h := sha256.New()
	for {
		if _, err := io.ReadFull(in, header[:]); err == io.EOF {
			return nil
		} else if err != nil {
			return fmt.Errorf("frame header: %w", err)
		}
		id := binary.BigEndian.Uint32(header[:4])
		n := binary.BigEndian.Uint32(header[5:])
		if header[4] > 1 || n > 128<<20 {
			return fmt.Errorf("invalid frame %d", id)
		}
		s.Reset()
		tape = tape[:0]
		h.Reset()
		for remaining := int(n); remaining > 0; {
			b := buf[:min(remaining, len(buf))]
			if _, err := io.ReadFull(in, b); err != nil {
				return fmt.Errorf("frame %d: %w", id, err)
			}
			h.Write(b)
			s.Push(b)
			remaining -= len(b)
		}
		v := s.Finish()
		for _, e := range tape {
			if e[2] >= e[3] || e[3] > v.Processed {
				return fmt.Errorf("event outside frame %d", id)
			}
		}
		record := observation{ID: id, SHA: hex.EncodeToString(h.Sum(nil)), Summary: v, Events: tape,
			Dropped: c.events > 0 && int(v.Events) > len(tape), Field: project(s.FieldSyntax()),
			Inner: s.InnerSyntax(), FieldInner: s.FieldInnerSyntax(),
			HTML: projectHTML(s.HTMLAttributes(), nil), FieldHTML: projectFieldHTML(s.FieldHTMLAttributes(), s.FieldSyntax()),
			SQL: projectSQL(s.SQLRelations(), nil), FieldSQL: projectFieldSQL(s.FieldSQLRelations(), s.FieldSyntax())}
		if err := enc.Encode(record); err != nil {
			return err
		}
	}
}
func run() error {
	c := config{}
	offline.BindInnerLanguages(flag.CommandLine, &c.opts.InnerLanguages)
	flag.BoolVar(&c.opts.SQLRelations, "sql-relations", false, "collect direct SQL comparisons and local scope coordinates")
	flag.BoolVar(&c.opts.HTMLAttributes, "html-attributes", false, "link HTML start tags, attribute values and embedded calls")
	field := flag.String("field-decoding", "none", "optional context: none, percent, form, json, percent-base64, double-percent, html-references")
	flag.StringVar(&c.backend, "backend", "incremental", "incremental, stream or pure (Go stream)")
	langs := flag.String("languages", "all", "comma-separated grammars")
	info := flag.Bool("schema", false, "print event vocabulary and resident sizes, then exit")
	flag.IntVar(&c.events, "events", 0, "maximum diagnostic events per field, 0 for fixed summary only")
	flag.IntVar(&c.chunk, "chunk", 8192, "input bytes per streaming step")
	flag.IntVar(&c.opts.MaxDepth, "depth", 0, "bounded stack depth, 0 for library default")
	flag.IntVar(&c.opts.MaxTokens, "tokens", 0, "token cap per field, 0 for library default")
	flag.IntVar(&c.opts.MaxBytes, "bytes", 0, "byte cap per field, 0 for library default")
	flag.Parse()
	if flag.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	switch *field {
	case "none":
	case "percent":
		c.opts.Field = ragel.FieldPercent
	case "form":
		c.opts.Field = ragel.FieldForm
	case "json":
		c.opts.Field = ragel.FieldJSONString
	case "percent-base64":
		c.opts.Field = ragel.FieldPercentBase64
	case "double-percent":
		c.opts.Field = ragel.FieldDoublePercent
	case "html-references":
		c.opts.Field = ragel.FieldHTMLReferences
	default:
		return fmt.Errorf("unknown field decoder")
	}
	if len(roleNames) != int(ragel.SyntaxRoles) {
		return fmt.Errorf("incompatible role table")
	}
	if *info {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{
			"schema": "secvec.syntax.projection.v1", "roles": roleNames, "languages": offline.SyntaxNames(), "layout": []string{"language_bit", "role", "start", "end", "depth"},
			"state_bytes": unsafe.Sizeof(ragel.SyntaxState{}), "summary_bytes": unsafe.Sizeof(ragel.SyntaxSummary{}), "scratch_bytes": unsafe.Sizeof(ragel.Scratch{}),
			"sql_comparators": sqlComparators, "sql_scope_kinds": sqlScopeKinds, "sql_relation_bytes": unsafe.Sizeof(ragel.SQLRelations{}),
			"sql_raw_layout":       []string{"left_start", "left_end", "operator_start", "operator_end", "right_start", "right_end"},
			"html_attribute_kinds": htmlKinds, "html_attribute_bytes": unsafe.Sizeof(ragel.HTMLAttributeSet{}),
			"html_raw_layout": []string{"tag_start", "tag_end", "name_start", "name_end", "value_start", "value_end", "call_start", "call_end"},
		})
	}
	var err error
	c.opts.Languages, err = offline.ParseLanguages(*langs)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(os.Stdout)
	if err = c.run(bufio.NewReader(os.Stdin), w); err != nil {
		return err
	}
	return w.Flush()
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
