package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Framing.
//
// One request per connection, one length-prefixed frame each way. A length prefix rather than
// a newline delimiter keeps the bound unambiguous: a peer cannot make the helper read an
// unbounded amount of data by never sending a terminator, and the helper cannot be made to
// allocate more than the declared maximum.
const (
	frameHeaderBytes = 4
)

// ErrFrameTooLarge reports a frame that exceeds the caller's bound.
var ErrFrameTooLarge = errors.New("frame exceeds its declared bound")

// ReadFrame reads one length-prefixed frame bounded by limit bytes, header included.
//
// A short read is reported as io.ErrUnexpectedEOF, so the caller can distinguish a truncated
// frame from a clean close.
func ReadFrame(reader io.Reader, limit int) ([]byte, error) {
	if limit < frameHeaderBytes {
		return nil, fmt.Errorf("%w: limit %d is smaller than the frame header", ErrFrameTooLarge, limit)
	}
	header := make([]byte, frameHeaderBytes)
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint32(header))
	if length <= 0 {
		return nil, fmt.Errorf("%w: empty frame", ErrFrameTooLarge)
	}
	if length > limit-frameHeaderBytes {
		return nil, fmt.Errorf("%w: declared %d bytes, limit is %d", ErrFrameTooLarge, length, limit-frameHeaderBytes)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// WriteFrame writes one length-prefixed frame.
//
// The payload bound is enforced here as well, so a helper cannot answer with more than the
// caller agreed to read.
func WriteFrame(writer io.Writer, payload []byte, limit int) error {
	if len(payload) == 0 {
		return errors.New("frame payload is empty")
	}
	if len(payload) > limit-frameHeaderBytes {
		return fmt.Errorf("%w: %d bytes, limit is %d", ErrFrameTooLarge, len(payload), limit-frameHeaderBytes)
	}
	header := make([]byte, frameHeaderBytes)
	binary.BigEndian.PutUint32(header, uint32(len(payload)))
	if _, err := writer.Write(header); err != nil {
		return err
	}
	_, err := writer.Write(payload)
	return err
}
