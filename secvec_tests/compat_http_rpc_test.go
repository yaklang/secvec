//go:build minirehs_regions

package secvec_tests

import (
	"encoding/binary"
)

func rpcTestFrame(flag byte, msg []byte) []byte {
	b := binary.BigEndian.AppendUint32([]byte{flag}, uint32(len(msg)))
	return append(b, msg...)
}

func rpcTestScalar(text string) []byte {
	return append(binary.AppendUvarint([]byte{10}, uint64(len(text))), text...)
}

const testRPCHeader = "Content-Type: application/grpc-web+proto\r\n"

const testRPCText = "Content-Type: application/grpc-web-text+proto\r\n"
