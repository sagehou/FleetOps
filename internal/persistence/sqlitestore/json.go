package sqlitestore

import (
	"encoding/json"
	"fmt"
)

// This file is the single place the storage layer serialises JSON.
//
// internal/domain and internal/app are forbidden from importing encoding/json (a layering test
// enforces it), because wire encoding is an adapter concern. Storage is the adapter that owns the
// persisted representation, so it does the encoding - and it does it here rather than inline in
// every repository, so every JSON column is encoded with the same settings.

// marshalJSON renders value as JSON text, using fallback for a nil or empty value.
//
// Encoding is compact and HTML escaping is disabled: the output is stored and read back by this
// package, never embedded in an HTML document, and escaping would make stored tags and labels
// differ from what the operator sent for no benefit.
func marshalJSON(value any, fallback string) (string, error) {
	if value == nil {
		return fallback, nil
	}
	buffer := &jsonBuffer{}
	encoder := json.NewEncoder(buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return "", fmt.Errorf("encode JSON column: %w", err)
	}
	encoded := buffer.trimNewline()
	if encoded == "" || encoded == "null" {
		return fallback, nil
	}
	return encoded, nil
}

// unmarshalJSON parses a stored JSON column into target.
//
// An empty column is replaced by fallback before parsing, so a row written before a column gained
// a default still reads back as the documented empty value instead of failing.
func unmarshalJSON(raw string, target any) error {
	if raw == "" {
		raw = "null"
	}
	if err := json.Unmarshal([]byte(raw), target); err != nil {
		return fmt.Errorf("decode JSON column: %w", err)
	}
	return nil
}

// jsonBuffer collects encoder output.
//
// json.Encoder appends a newline; storing it would make the column value differ from what a
// comparison against a literal expects, so trimNewline removes exactly that byte.
type jsonBuffer struct {
	data []byte
}

// Write implements io.Writer.
func (b *jsonBuffer) Write(p []byte) (int, error) {
	b.data = append(b.data, p...)
	return len(p), nil
}

// trimNewline removes the trailing newline json.Encoder adds.
func (b *jsonBuffer) trimNewline() string {
	trimmed := b.data
	for len(trimmed) > 0 && (trimmed[len(trimmed)-1] == '\n' || trimmed[len(trimmed)-1] == '\r') {
		trimmed = trimmed[:len(trimmed)-1]
	}
	return string(trimmed)
}
