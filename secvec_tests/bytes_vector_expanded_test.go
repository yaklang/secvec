//go:build secvec_vector_expanded

package secvec_tests

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// Evaluation only. Inputs and offline vectors stay in the private corpus.
// The inner-text lane is deliberately distinct from its original HTTP frame.
const expandedDir = "experiments/vector-expanded-94ab1ff-20261229"

type expandedPanel struct {
	Path, Name, Kind, Group, Expected, Frame, Source, Gold, GoldSHA string
	Rows                                                            int
}

func expandedOpen(t *testing.T, root, path string) io.Reader {
	t.Helper()
	if !filepath.IsLocal(path) {
		t.Fatal("invalid corpus path")
	}
	f, e := os.Open(filepath.Join(root, path))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { f.Close() })
	if !strings.HasSuffix(path, ".zst") {
		return f
	}
	z, e := zstd.NewReader(f, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(256<<20))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(z.Close)
	return z
}

func expandedManifest(t *testing.T, root, name, hash string) []expandedPanel {
	t.Helper()
	if root == "" {
		t.Fatal("set SECVEC_CORPUS")
	}
	data, e := os.ReadFile(filepath.Join(root, expandedDir, name))
	if e != nil {
		t.Fatal(e)
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != hash {
		t.Fatal("expanded manifest differs")
	}
	var all []expandedPanel
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte{'\n'}) {
		var p expandedPanel
		if e = json.Unmarshal(line, &p); e != nil {
			t.Fatal(e)
		}
		all = append(all, p)
	}
	return all
}

func expandedRows(t *testing.T, root string, p expandedPanel, visit func(int, [32]byte, []byte, []byte)) {
	t.Helper()
	raw := expandedOpen(t, root, p.Path)
	dh, gh := sha256.New(), sha256.New()
	var decoder *json.Decoder
	if p.Source == "inner" {
		decoder = json.NewDecoder(raw)
	} else {
		raw = io.TeeReader(raw, dh)
	}
	old := io.TeeReader(expandedOpen(t, root, p.Gold), gh)
	width := 256
	if p.Kind == "http" {
		width = 128
	}
	ref := make([]byte, 41+4*width)
	var hdr [9]byte
	var body []byte
	for i := 0; i < p.Rows; i++ {
		if _, e := io.ReadFull(old, ref); e != nil {
			t.Fatal(i, e)
		}
		n := int(binary.BigEndian.Uint32(ref[5:9]))
		if n > 128<<20 {
			t.Fatal(i, "invalid length")
		}
		if decoder != nil {
			var rec struct{ Input string }
			if e := decoder.Decode(&rec); e != nil {
				t.Fatal(i, e)
			}
			body = []byte(rec.Input)
			binary.BigEndian.PutUint32(hdr[:], uint32(i))
			hdr[4] = 255
			binary.BigEndian.PutUint32(hdr[5:], uint32(len(body)))
			dh.Write(hdr[:])
			dh.Write(body)
		} else {
			if _, e := io.ReadFull(raw, hdr[:]); e != nil {
				t.Fatal(i, e)
			}
			if cap(body) < n {
				body = make([]byte, n)
			}
			body = body[:n]
			if _, e := io.ReadFull(raw, body); e != nil {
				t.Fatal(i, e)
			}
		}
		key := sha256.Sum256(body)
		if len(body) != n || !bytes.Equal(ref[:9], hdr[:]) || !bytes.Equal(ref[9:41], key[:]) {
			t.Fatal(i, "row identity mismatch")
		}
		visit(i, key, body[:n:n], ref[41:])
	}
	var tail [1]byte
	if _, e := io.ReadFull(old, tail[:]); e != io.EOF {
		t.Fatal("extra oracle data")
	}
	if decoder != nil {
		if decoder.Decode(new(json.RawMessage)) != io.EOF {
			t.Fatal("extra inner data")
		}
	} else if _, e := io.ReadFull(raw, tail[:]); e != io.EOF {
		t.Fatal("extra input")
	}
	if fmt.Sprintf("%x", dh.Sum(nil)) != p.Frame || fmt.Sprintf("%x", gh.Sum(nil)) != p.GoldSHA {
		t.Fatal("frozen digest mismatch")
	}
}

func expandedDiff(v []float32, ref []byte) int {
	for i, x := range v {
		if math.Float32bits(x) != binary.LittleEndian.Uint32(ref[i*4:]) {
			return i
		}
	}
	return -1
}

func TestBytesVectorExpanded(t *testing.T) {
	root := os.Getenv("SECVEC_CORPUS")
	panels := expandedManifest(t, root, "payload-all.jsonl", "7c5576ea158eaf864841238aa8796175c26a0c70419717c715cca542decf6fb8")
	var r byteVectorReader
	seen := make(map[[32]byte]bool)
	var total, failed int
	var w *bufio.Writer
	if path := os.Getenv("SECVEC_VECTOR_FAILURES"); path != "" {
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		w = bufio.NewWriter(f)
		defer func() {
			if e := w.Flush(); e != nil {
				t.Error(e)
			}
			if e := f.Close(); e != nil {
				t.Error(e)
			}
		}()
		fmt.Fprintln(w, "panel\trow\tboundary\tstate\tstatus\tmissing\tfirst64\tfirst128\tfirst256")
	}
	for _, p := range panels {
		t.Run(p.Name, func(t *testing.T) {
			var boundary, missing, diff, rows int
			var exact [3]int
			expandedRows(t, root, p, func(i int, key [32]byte, raw, ref []byte) {
				rows++
				total++
				valid := r.read(raw, int(binary.BigEndian.Uint32(key[:4]))%(len(raw)+1))
				clear(raw)
				a, okA := r.result.Vector64()
				b, okB := r.result.Vector()
				c, okC := r.result.Vector4x()
				first := [3]int{-2, -2, -2}
				for j, v := range [][]float32{a[:], b[:], c[:]} {
					if valid && [3]bool{okA, okB, okC}[j] {
						first[j] = expandedDiff(v, ref)
						if first[j] == -1 {
							exact[j]++
						}
					}
				}
				bad := first != [3]int{-1, -1, -1}
				seen[key] = seen[key] || bad
				if !bad {
					return
				}
				failed++
				switch {
				case !valid:
					boundary++
				case !okA || !okB || !okC:
					missing++
				default:
					diff++
				}
				if w != nil {
					fmt.Fprintf(w, "%s\t%d\t%t\t%d\t%d\t%d\t%d\t%d\t%d\n", p.Name, i, valid, r.result.State, r.session.Coverage().Status, r.result.Projection.Missing, first[0], first[1], first[2])
				}
			})
			t.Logf("panel=%s group=%s rows=%d exact=%v boundary=%d missing=%d different=%d", p.Name, p.Group, rows, exact, boundary, missing, diff)
			if rows != p.Rows || boundary+missing+diff != 0 {
				t.Error("require every vector bit to match")
			}
		})
	}
	var uniqueBad int
	for _, bad := range seen {
		if bad {
			uniqueBad++
		}
	}
	t.Logf("expanded total=%d failed=%d distinct=%d distinct_failed=%d", total, failed, len(seen), uniqueBad)
	if total != 948157 || len(seen) != 640098 || failed != 0 {
		t.Error("expanded replay incomplete or nonidentical")
	}
}

// TestExpandedHTTPReference verifies identity and integrity of the legacy
// HTTP-only reference archive. It deliberately makes no parity claim for a
// standalone field. Context: EmbedHTTP2x(request, nil, zero FlowMeta).
func TestExpandedHTTPReference(t *testing.T) {
	root := os.Getenv("SECVEC_CORPUS")
	panels := expandedManifest(t, root, "http-all.jsonl", "569c41b48496f4e5bb3d0ecbb2581c04322507087f810a7226f19b74c961249f")
	seen := make(map[[32]byte]struct{}, 2402933)
	total := 0
	for _, p := range panels {
		t.Run(p.Name, func(t *testing.T) {
			if p.Kind != "http" {
				t.Fatal("unexpected input kind")
			}
			expandedRows(t, root, p, func(i int, key [32]byte, raw, ref []byte) {
				if len(ref) != 128*4 || len(raw) == 0 {
					t.Fatal(i, "incomplete HTTP fixture")
				}
				seen[key] = struct{}{}
				total++
			})
		})
	}
	t.Logf("HTTP references rows=%d distinct=%d", total, len(seen))
	if total != 2601347 || len(seen) != 2402933 {
		t.Error("incomplete HTTP archive")
	}
}
