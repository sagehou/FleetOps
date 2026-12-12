package mock

import (
	"bytes"
	"io"
	"net/http"
)

// readLimited reads up to limit bytes of a request body and replaces the body so
// the wrapped handler can still consume it.
func readLimited(r *http.Request, limit int64) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, limit))
	if err != nil {
		return nil, err
	}
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))

	return body, nil
}
