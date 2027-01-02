package fieldplan

import (
	"strings"
	"testing"
)

func TestUnitShapeBoundaries(t *testing.T) {
	for _, tc := range []struct {
		word        string
		must, never Unit
	}{
		{"/", UnitFile, UnitStage},
		{"/tmp/item", UnitFile | UnitStage, UnitNativePath},
		{"/tmp/item/", UnitFile, UnitStage},
		{"C:/cache/item", UnitNativePath | UnitNativeStage, UnitFile},
		{"D:\\public\\leaf", UnitNativePath | UnitNativeStage, UnitFile},
		{"D:/publicity/a", UnitNativePath, UnitNativeStage},
		{"name\xfe", UnitKey, UnitVariable | UnitNativeName | UnitFile},
		{"label|value", 0, UnitKey},
		{strings.Repeat("_", 24), UnitVariable, UnitNativeName},
		{strings.Repeat("_", 25), 0, UnitVariable},
		{"x1", UnitVariable | UnitNativeName, UnitDecimal},
		{"05", UnitDecimal, UnitVariable | UnitNativeName},
		{"ls", UnitOperation | UnitExtended, UnitFile},
		{"/bin/ls", UnitOperation | UnitFile, UnitExtended},
		{strings.Repeat(" ", 126) + "ls", UnitOperation, UnitExtended},
		{strings.Repeat(" ", 127) + "ls", 0, UnitOperation},
		{"-O", UnitValue, UnitOption | UnitBody},
		{"+o", UnitValue, UnitBody},
		{"-e", UnitOption, UnitBody},
		{"-ec", UnitBody, UnitOption},
		{"-ce", 0, UnitBody | UnitOption},
		{"posix", UnitSetting, UnitBody | UnitOption},
	} {
		b := []byte(tc.word)
		got := TokenPath(b)
		if !got.HasAll(tc.must) || got.HasAny(tc.never) || TokenUnit(b) != got&^(UnitKey|UnitNativeStage) {
			t.Fatalf("width=%d shape=%x required=%x excluded=%x", len(b), got, tc.must, tc.never)
		}
	}
}

func TestUnitNoAlloc(t *testing.T) {
	b := []byte("report-005.log")
	if allocs := testing.AllocsPerRun(100, func() {
		if !TokenPath(b).HasAll(UnitNativeName|UnitKey) || TokenUnit(b) != UnitNativeName {
			panic("token classification")
		}
	}); allocs != 0 {
		t.Fatalf("%g allocs", allocs)
	}
}
