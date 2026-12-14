package helper_test

import (
	"encoding/json"
	"strconv"
	"strings"
	"sync/atomic"
)

// jsonMarshal and jsonUnmarshal keep the test body readable: the helper's wire format is plain
// JSON and a test that builds one by hand must use the same encoding.
func jsonMarshal(value any) ([]byte, error) { return json.Marshal(value) }

// jsonUnmarshal decodes one helper document.
func jsonUnmarshal(data []byte, target any) error { return json.Unmarshal(data, target) }

// equalStrings compares two call lists.
func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

// requestCounter makes every test request carry a distinct nonce.
//
// The helper reserves a nonce before it looks at the operation, so a test that sends several
// requests must not reuse one by accident: a replay refusal would mask the behaviour under
// test.
var requestCounter atomic.Uint64

// uniqueNonce returns a 32-character nonce that is unique within the test binary.
func uniqueNonce() string {
	value := strconv.FormatUint(requestCounter.Add(1), 10)
	return strings.Repeat("0", 32-len(value)) + value
}
