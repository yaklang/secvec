//go:build secvec_training

// Command secvec-payload-context exports private, framed training data
// as fixed-width numeric observations. See fit.py for the full invocation.
package main

import (
	"bufio"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"math"
	"os"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/offline"
)

func encode(input io.Reader, output io.Writer) error {
	r := bufio.NewReaderSize(input, 1<<18)
	w := bufio.NewWriterSize(output, 1<<18)
	if _, err := w.WriteString("SVCTXF01"); err != nil {
		return err
	}
	var data []byte
	for {
		f, err := offline.ReadFrame(r, 128<<20, data)
		if err == io.EOF {
			return w.Flush()
		}
		if err != nil {
			return err
		}
		data = f.Raw
		err = secvec.WalkPayloadContext(data, func(x [136]float32) error {
			var record [8 + 4*136]byte
			binary.LittleEndian.PutUint32(record[:], f.ID)
			record[4] = f.Label
			for j, v := range x {
				binary.LittleEndian.PutUint32(record[8+4*j:], math.Float32bits(v))
			}
			_, err := w.Write(record[:])
			return err
		})
		if err != nil {
			return err
		}
	}
}

func main() {
	seed := flag.Bool("builtin-seed", false, "write the isolated v1 seed in the framed input format instead of encoding features")
	seedV2 := flag.Bool("builtin-seed-v2", false, "write the v2 seed after group exclusions, keeping the original frame IDs")
	families := flag.Bool("builtin-families-v2", false, "write training families keyed by positive v2 frame ID")
	flag.Parse()
	var err error
	switch {
	case flag.NArg() != 0:
		err = fmt.Errorf("unexpected positional arguments")
	case *seed && *seedV2 || *families && (*seed || *seedV2):
		err = fmt.Errorf("select one seed export")
	case *families:
		err = builtinSelection(os.Stdout, releaseV2, true)
	case *seedV2:
		err = builtinSeed(os.Stdout, releaseV2)
	case *seed:
		err = builtinSeed(os.Stdout, release)
	default:
		err = encode(os.Stdin, os.Stdout)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
