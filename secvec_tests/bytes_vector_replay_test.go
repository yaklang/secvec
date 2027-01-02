//go:build secvec_vector_replay

package secvec_tests

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
)

// External data only. The old process recorded each 9-byte frame header,
// input SHA-256 and 256 little-endian float32 words. The first 128 are
// its standalone model input. Payload does not supply HTTP context.
// SECVEC_CORPUS points to the corpus root, with evaluation/frames and
// experiments/bytes-vector-94ab1ff-20261229. Run with -count=1.
var bvPanels = []struct {
	name          string
	rows          int
	frame, oracle string
}{
	{"wild", 3554, "f19fc75355a462b8d2aca8f1ff8bef3cde759a2ff04b78baa667ada131bc9a93", "9b131e8b2b13703521ed07963c1ce5d611fc8b6dbcb8ba9564937b3399053bc7"},
	{"hard", 1200, "feaa5097038a37ee0f540bc0022517a7a8af070b0fa0fd97eedd2a1a7b6b5710", "8f5dee43534159e379ca93fcef2dfaf75e4fef1cc1f012a7fb7e57377a167527"},
	{"english_context_v1", 21894, "5bb170b308c385ca08e599f438d626ffae10a69d7b6f2ea18c0dcb9e85cdf746", "613436b8cf203dd95d926bbf91909669cc63a6f1cc8450dbded12e4f5795aea9"},
	{"opensource", 168346, "a49d6cf57135fe3be6ca158c5737b09ebb2cc9e707bfef5b995262ac9ea96558", "d021ee1b27b4db65d459e11465e56eaaea24d07fe24d36015791d5e3d7ff0b52"},
	{"web_context_v1", 22312, "11421cf4795fed4d97dd826283077ca8aca48b029d579f45ef643df944a8ec04", "e7c3c8ffb2fca9c9e5591b995d06c60da1a86d24b407c05c0b8739d5d6c6ae29"},
	{"english_guard_v1", 4276, "e4aa9ad8f16db84328b14d8a26a3e84109f9c818fd9f4e17511c30bb0dffbe0b", "c891e156a844cc45c046082cf76566eaf571999b77f45048afe13fbe2b7d0f53"},
	{"portuguese_guard_v1", 9549, "43bbae3acb68e37e3ce847639ac068ffb28b5f5b50912688e789c028aa85fa7e", "ce49f0e5656b6fe4d05bc88430d10e50cf5b47433b87e35df5489c53c25b7541"},
}

func bvFile(t *testing.T, path, digest string, limit int64) []byte {
	t.Helper()
	f, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	d, e := zstd.NewReader(f, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(256<<20))
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	data, e := io.ReadAll(io.LimitReader(d, limit+1))
	if e != nil {
		t.Fatal(e)
	}
	if int64(len(data)) > limit || fmt.Sprintf("%x", sha256.Sum256(data)) != digest {
		t.Fatal("size or digest mismatch", filepath.Base(path))
	}
	return data
}

// A wide result must come from the same detached field. Never rescan input
// or pad missing dimensions. Missing API is a failing capability in this gate.
type bvWide interface{ Vector4x() (sv.PVec4x, bool) }

type bvTally struct {
	Exact256, Unavailable256, Unequal256                                                                             int
	States                                                                                                           [6]int
	Derived, Rows, Exact64, Exact128, Unequal128, Unavailable, Boundary, Overflow, UnknownNonzero, Measured, Changed int
}

func TestBytesVectorReplay(t *testing.T) {
	root := os.Getenv("SECVEC_CORPUS")
	if root == "" {
		t.Fatal("set SECVEC_CORPUS to the local corpus root")
	}
	var r byteVectorReader
	for _, panel := range bvPanels {
		t.Run(panel.name, func(t *testing.T) {
			const step = 9 + 32 + 256*4
			input := bvFile(t, filepath.Join(root, "evaluation", "frames", panel.name+".bin.zst"), panel.frame, 128<<20)
			gold := bvFile(t, filepath.Join(root, "experiments", "bytes-vector-94ab1ff-20261229", panel.name+".gold.zst"), panel.oracle, int64(step*panel.rows))
			if len(gold) != step*panel.rows {
				t.Fatal("wrong vector count")
			}
			var w *bufio.Writer
			if dir := os.Getenv("SECVEC_VECTOR_RESULTS"); dir != "" {
				file, err := os.OpenFile(filepath.Join(dir, panel.name+".tsv"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
				if err != nil {
					t.Fatal(err)
				}
				w = bufio.NewWriter(file)
				defer func() {
					if err := w.Flush(); err != nil {
						t.Error(err)
					}
					if err := file.Close(); err != nil {
						t.Error(err)
					}
				}()
				fmt.Fprintln(w, "row\tid\tboundary_ok\tview\tstate\tstatus\tready\tfirst_diff\tmask_bits_sha256")
			}
			var totals bvTally
			var mismatch, missing [128]int
			for i := 0; i < panel.rows; i++ {
				rec := gold[i*step : (i+1)*step]
				if len(input) < 9 || !bytes.Equal(rec[:9], input[:9]) {
					t.Fatalf("row %d: header mismatch", i)
				}
				n := int(binary.BigEndian.Uint32(rec[5:9]))
				if n > len(input)-9 {
					t.Fatal("short input")
				}
				raw := input[9 : 9+n : 9+n]
				input = input[9+n:]
				key := sha256.Sum256(raw)
				if !bytes.Equal(rec[9:41], key[:]) {
					t.Fatalf("row %d: spelling mismatch", i)
				}
				totals.Rows++
				boundaryOK := r.read(raw, i%(n+1))
				clear(raw)
				f := &r.result
				c := r.session.Coverage()
				if c.Machine.Dropped > 0 || c.Flow.Dropped > 0 || c.Status&ragel.Overflow != 0 {
					totals.Overflow++
				}
				v, ready := f.Vector()
				if w != nil {
					var bits [128 * 5]byte
					first := -1
					for j := 0; j < 128; j++ {
						if ready || f.Projection.Has(j) {
							x := math.Float32bits(f.Projection.Vector[j])
							if ready {
								x = math.Float32bits(v[j])
							}
							bits[j*5] = 1
							binary.LittleEndian.PutUint32(bits[j*5+1:], x)
							if ready && first < 0 && x != binary.LittleEndian.Uint32(rec[41+j*4:]) {
								first = j
							}
						}
					}
					fmt.Fprintf(w, "%d\t%d\t%t\t%d\t%d\t%d\t%t\t%d\t%x\n", i, binary.BigEndian.Uint32(rec[:4]), boundaryOK, f.View, f.State, c.Status, ready, first, sha256.Sum256(bits[:]))
				}
				if !boundaryOK {
					totals.Boundary++
					continue
				}
				totals.States[f.State]++
				if f.View != ragel.RawView {
					totals.Derived++
				}
				if wide, ok := any(f).(bvWide); !ok {
					totals.Unavailable256++
				} else if wideVec, complete := wide.Vector4x(); !complete {
					totals.Unavailable256++
				} else {
					same := true
					for j, x := range wideVec {
						if math.Float32bits(x) != binary.LittleEndian.Uint32(rec[41+j*4:]) {
							if same && totals.Unequal256 < 3 {
								t.Logf("wide mismatch row=%d d=%d", i, j)
							}
							same = false
						}
					}
					if same {
						totals.Exact256++
					} else {
						totals.Unequal256++
					}
				}
				equal64, equal128 := ready, ready
				for j := 0; j < 128; j++ {
					want := binary.LittleEndian.Uint32(rec[41+j*4:])
					if ready {
						if math.Float32bits(v[j]) != want {
							if j < 64 {
								equal64 = false
							}
							equal128 = false
							if totals.Unequal128 < 3 && mismatch[j] == 0 {
								t.Logf("first unequal complete row=%d d=%d", i, j)
							}
							mismatch[j]++
						}
					} else if f.Projection.Has(j) {
						// A partial coordinate is a pre-model observation. Its difference
						// from a final, weighted coordinate is diagnostic only.
						totals.Measured++
						if math.Float32bits(f.Projection.Vector[j]) != want {
							totals.Changed++
						}
					} else if want != 0 {
						missing[j]++
						totals.UnknownNonzero++
					}
				}
				if equal64 {
					totals.Exact64++
				}
				if equal128 {
					totals.Exact128++
				} else if ready {
					totals.Unequal128++
				} else {
					totals.Unavailable++
				}
			}
			if len(input) != 0 {
				t.Fatal("trailing frames")
			}
			t.Logf("results %+v", totals)
			t.Logf("complete unequal by coordinate %v", mismatch)
			t.Logf("missing nonzero by coordinate %v", missing)
			if totals.Exact256 != panel.rows {
				t.Errorf("standalone 256d exact vectors %d/%d", totals.Exact256, panel.rows)
			}
			if totals.Exact64 != panel.rows || totals.Exact128 != panel.rows {
				t.Errorf("standalone exact vectors %d/%d", totals.Exact128, panel.rows)
			}
		})
	}
}
