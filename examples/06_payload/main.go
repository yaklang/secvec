// Command 06_payload detects a document without HTTP context.
package main

import (
	"fmt"
	"log"

	sv "github.com/yaklang/secvec"
)

func main() {
	model, err := sv.DefaultPayloadModel()
	if err != nil {
		log.Fatal(err)
	}
	r, err := model.DetectPayload([]byte("Find a blue notebook"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("alert=%t review=%t incomplete=%t family=%q bytes=[%d,%d)\n",
		r.Alert, r.Review, r.Incomplete, r.Family, r.Evidence.ByteStart, r.Evidence.ByteEnd)
}
