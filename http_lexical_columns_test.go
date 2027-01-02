package secvec

import (
	"github.com/yaklang/secvec/vecplan"
	"reflect"
	"slices"
	"strconv"
	"testing"
)

func TestHTTPScoreColumnLifetime(t *testing.T) {
	var a fieldKeyRows
	a.reset(4)
	first := a.acquire(0, "Data")
	var keys vecplan.LexicalKeys
	keys.Collect([]byte("Data"))
	if first == nil || !slices.Equal(keys.Index[:keys.Count], first) {
		t.Fatal("lost row")
	}
	if a.acquire(1, "a") == nil || a.acquire(2, "") != nil {
		t.Fatal("short and empty calibration are distinct")
	}
	a.acquire(3, "another field is longer and may grow the arena")
	if got := a.acquire(0, "value no longer available"); !slices.Equal(got, first) {
		t.Fatal("reacquired a committed slot")
	}
	a.reset(1)
	if a.acquire(0, "x") == nil || len(a.rows[0]) != 0 {
		t.Fatal("retained a previous message")
	}
	a.reset(4)
	for i := range a.rows {
		if a.rows[i] != nil {
			t.Fatal("retained a previous slot")
		}
	}
}

func TestHTTPScoreColumnReduction(t *testing.T) {
	m := chainTestHead(t)
	c := NewChain(PolicyRunAll, &ModelStage{Model: m}, &ModelStage{Model: m})
	var rows []PVec2x
	var columns [][]uint16
	var arena []byte
	var ends []uintptr
	var a fieldKeyRows
	a.reset(37)
	for i := 0; i < 37; i++ {
		value := []string{"", "A", "xy", "abc", "重复", "Example." + strconv.Itoa(i)}[i%6]
		v := EmbedPayload2x([]byte(value))
		rows = append(rows, v)
		arena = append(arena, value...)
		ends = append(ends, uintptr(len(arena)))
		columns = append(columns, a.acquire(i, value))
	}
	observe := func(i int) Prediction {
		var signal lexicalSignal
		var captured *lexicalSignal
		if columns[i] != nil {
			signal.keys.Count = copy(signal.keys.Index[:], columns[i])
			captured = &signal
		}
		return c.runAcquiredFast(rows[i][:], captured, nil)
	}
	expected := make([]Prediction, len(rows))
	var start uintptr
	for i, end := range ends {
		expected[i] = c.runSliceFast(rows[i][:], arena[start:end])
		if !reflect.DeepEqual(expected[i], observe(i)) {
			t.Fatalf("slot %d changed", i)
		}
		start = end
	}
	if !m.canFuseFastVerdicts() {
		return
	}
	byBytes := make([]Prediction, len(rows))
	byColumn := make([]Prediction, len(rows))
	m.predictBatchViaC(rows, byBytes, arena, ends)
	clear(arena)
	m.predictKeyBatch(rows, byColumn, columns)
	for i := range rows {
		if !reflect.DeepEqual(byBytes[i], byColumn[i]) || !reflect.DeepEqual(byColumn[i], expected[i]) {
			t.Fatalf("native row %d diverges", i)
		}
	}
}
