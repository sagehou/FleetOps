package docker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
)

// Read implements adapters.LogSource for Docker container logs (Issue #19).
//
// It asks the Engine for a bounded tail (or a followed tail) and demultiplexes the Engine's
// stdout/stderr frames. It never uses the Engine API to write, exec or change a container:
// the only request is the read-only logs endpoint, and the container reference is validated
// as an identifier before it becomes a path segment.
func (r *Runtime) Read(ctx context.Context, request adapters.LogReadRequest, emit func(adapters.LogReadLine) error) error {
	if request.Source != adapters.LogSourceDocker {
		return fmt.Errorf("%w: the docker adapter only reads docker logs", adapters.ErrDenied)
	}
	container := strings.TrimSpace(request.Target)
	if !validContainerID(container) {
		return fmt.Errorf("%w: the container reference is not an identifier", adapters.ErrDenied)
	}
	if _, err := r.probe(ctx); err != nil {
		return err
	}
	lines := request.Lines
	if lines <= 0 {
		lines = 200
	}
	query := url.Values{
		"stdout":     {"1"},
		"stderr":     {"1"},
		"timestamps": {"1"},
		"tail":       {strconv.Itoa(lines)},
	}
	if !request.Since.IsZero() {
		query.Set("since", request.Since.UTC().Format(time.RFC3339Nano))
	}
	if !request.Until.IsZero() {
		query.Set("until", request.Until.UTC().Format(time.RFC3339Nano))
	}
	if request.Follow {
		query.Set("follow", "1")
	}
	body, err := r.client.getStream(ctx, "/containers/"+container+"/logs", query)
	if err != nil {
		return err
	}
	defer func() { _ = body.Close() }()

	maxBytes := request.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 256 << 10
	}
	reader := bufio.NewReaderSize(io.LimitReader(body, int64(maxBytes)+1), 16<<10)
	read := 0
	for {
		header := make([]byte, 8)
		if _, err := io.ReadFull(reader, header); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("read docker log stream: %w", err)
		}
		read += len(header)
		if read > maxBytes {
			return nil
		}
		if !isDockerFrameHeader(header) {
			// A TTY container's log response is a raw byte stream with no frame headers.
			// Put the bytes back and consume it as newline-delimited text.
			return readRawDockerLogs(ctx, io.MultiReader(bytes.NewReader(header), reader), adapters.LogStreamStdout,
				maxBytes, read, emit)
		}
		length := int(binary.BigEndian.Uint32(header[4:]))
		if length < 0 || length > 1<<20 {
			return fmt.Errorf("read docker log stream: a frame is larger than the accepted bound")
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(reader, payload); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("read docker log stream payload: %w", err)
		}
		read += len(payload)
		if read > maxBytes {
			return nil
		}
		streamName := adapters.LogStreamStdout
		if header[0] == 2 {
			streamName = adapters.LogStreamStderr
		}
		if err := emitDockerLines(payload, streamName, emit); err != nil {
			return err
		}
	}
}

// isDockerFrameHeader reports whether the eight bytes are a Docker stdcopy header.
//
// The stream type is 0, 1 or 2 and the three reserved bytes are zero. A raw TTY stream can
// coincidentally start with such bytes, but the probability is low and the failure is a
// misparsed first line, not a security issue; the Engine sets the frame format from the
// container's TTY setting, which the adapter cannot know without an inspect.
func isDockerFrameHeader(header []byte) bool {
	return len(header) == 8 && header[0] <= 2 && header[1] == 0 && header[2] == 0 && header[3] == 0
}

// readRawDockerLogs consumes a non-multiplexed stream.
func readRawDockerLogs(ctx context.Context, reader io.Reader, streamName string,
	limit, alreadyRead int, emit func(adapters.LogReadLine) error) error {
	buffered := bufio.NewReaderSize(reader, 16<<10)
	total := alreadyRead
	for {
		line, err := buffered.ReadString('\n')
		if len(line) > 0 {
			total += len(line)
			if total > limit {
				return nil
			}
			if emitErr := emitDockerLine(line, streamName, emit); emitErr != nil {
				return emitErr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("read docker log stream: %w", err)
		}
	}
}

// emitDockerLines splits one frame into lines and emits each with its timestamp.
func emitDockerLines(payload []byte, streamName string, emit func(adapters.LogReadLine) error) error {
	for _, raw := range strings.Split(string(payload), "\n") {
		if raw == "" {
			continue
		}
		if err := emitDockerLine(raw, streamName, emit); err != nil {
			return err
		}
	}
	return nil
}

// emitDockerLine parses the RFC 3339 timestamp Docker prefixes to each line.
func emitDockerLine(raw, streamName string, emit func(adapters.LogReadLine) error) error {
	line := strings.TrimSuffix(strings.TrimSuffix(raw, "\n"), "\r")
	observed := time.Time{}
	if stamp, rest, found := strings.Cut(line, " "); found {
		if parsed, err := time.Parse(time.RFC3339Nano, stamp); err == nil {
			observed = parsed
			line = rest
		}
	}
	return emit(adapters.LogReadLine{
		Timestamp: observed,
		Stream:    streamName,
		Message:   line,
	})
}

// ensure the runtime satisfies the log source interface.
var _ adapters.LogSource = (*Runtime)(nil)
