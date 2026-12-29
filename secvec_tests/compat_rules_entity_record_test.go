package secvec_tests

import (
	"strings"
)

func encodeRecordQuotes(s string) string { return strings.ReplaceAll(s, `"`, "&quot;") }

const productList = `{"total":2,"catalog":{"currency":"JPY","rows":[{"name":"蓝色衬衫","size":12},{"name":"T-shirt","size":8}]}}`
