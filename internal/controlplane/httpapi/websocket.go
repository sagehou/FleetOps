package httpapi

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Minimal RFC 6455 server-side WebSocket.
//
// The project deliberately carries no WebSocket dependency: the only client-facing stream
// surface is this log endpoint, and a general-purpose library would add a connection state
// machine and a large API for one framing format. This file implements the server half that
// the endpoint actually needs: the opening handshake, bounded text frames, close/ping/pong
// handling and a read loop that reports a disconnect. It never accepts a masked frame from
// the server side, never fragments a server message and never reads a payload above the
// documented bound.

const (
	websocketGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	opcodeContinuation = 0x0
	opcodeText         = 0x1
	opcodeBinary       = 0x2
	opcodeClose        = 0x8
	opcodePing         = 0x9
	opcodePong         = 0xA

	maxWebSocketControlPayload = 125
	maxWebSocketPayload        = 64 << 10
	// websocketWriteTimeout bounds one frame write, so a client that stops reading cannot
	// hold the stream slot past the lifetime timer.
	websocketWriteTimeout = 10 * time.Second
)

var (
	errWebSocketUpgrade  = errors.New("the request is not a valid WebSocket upgrade")
	errWebSocketTooLarge = errors.New("the WebSocket frame exceeds the accepted bound")
	errWebSocketProtocol = errors.New("the WebSocket peer sent an invalid frame")
)

// websocketConn is one hijacked connection.
type websocketConn struct {
	conn net.Conn
	br   *bufio.Reader
	bw   *bufio.Writer

	writeMu sync.Mutex
	once    sync.Once
}

// isWebSocketUpgrade reports whether the headers ask for an RFC 6455 upgrade.
func isWebSocketUpgrade(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return false
	}
	if !headerContainsToken(r.Header.Get("Connection"), "upgrade") {
		return false
	}
	if strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != "13" {
		return false
	}
	return strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")) != ""
}

// headerContainsToken reports whether a comma-separated header contains a token.
func headerContainsToken(value, token string) bool {
	for _, part := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

// upgradeWebSocket hijacks the response and completes the opening handshake.
func upgradeWebSocket(w http.ResponseWriter, r *http.Request) (*websocketConn, error) {
	if !isWebSocketUpgrade(r) {
		return nil, errWebSocketUpgrade
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("the server cannot hijack a response")
	}
	conn, buf, err := hijacker.Hijack()
	if err != nil {
		return nil, err
	}
	// The HTTP server's write deadline is inherited by the hijacked connection. A log stream
	// is deliberately longer than a normal response, so clear both deadlines and let the
	// stream's own lifetime timer close it.
	_ = conn.SetDeadline(time.Time{})

	accept := websocketAcceptKey(r.Header.Get("Sec-WebSocket-Key"))
	if _, err := buf.WriteString("HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := buf.Flush(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &websocketConn{conn: conn, br: buf.Reader, bw: buf.Writer}, nil
}

// websocketAcceptKey computes the handshake response value.
func websocketAcceptKey(key string) string {
	sum := sha1.Sum([]byte(strings.TrimSpace(key) + websocketGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// WriteText writes one unfragmented text frame.
func (c *websocketConn) WriteText(payload []byte) error {
	if len(payload) > maxWebSocketPayload {
		return errWebSocketTooLarge
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(websocketWriteTimeout))

	header := make([]byte, 0, 10)
	header = append(header, 0x80|opcodeText)
	switch {
	case len(payload) <= 125:
		header = append(header, byte(len(payload)))
	case len(payload) <= 65535:
		header = append(header, 126, byte(len(payload)>>8), byte(len(payload)))
	default:
		header = append(header, 127)
		length := make([]byte, 8)
		binary.BigEndian.PutUint64(length, uint64(len(payload)))
		header = append(header, length...)
	}
	if _, err := c.bw.Write(header); err != nil {
		return err
	}
	if _, err := c.bw.Write(payload); err != nil {
		return err
	}
	return c.bw.Flush()
}

// writeClose sends a close frame with the documented status code.
func (c *websocketConn) writeClose(code uint16, reason string) {
	if len(reason) > maxWebSocketControlPayload-2 {
		reason = reason[:maxWebSocketControlPayload-2]
	}
	payload := make([]byte, 2+len(reason))
	binary.BigEndian.PutUint16(payload, code)
	copy(payload[2:], reason)

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(websocketWriteTimeout))
	header := []byte{0x80 | opcodeClose, byte(len(payload))}
	if _, err := c.bw.Write(header); err != nil {
		return
	}
	if _, err := c.bw.Write(payload); err != nil {
		return
	}
	_ = c.bw.Flush()
}

// writePong echoes a ping payload.
func (c *websocketConn) writePong(payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(websocketWriteTimeout))
	header := []byte{0x80 | opcodePong, byte(len(payload))}
	if _, err := c.bw.Write(header); err != nil {
		return err
	}
	if _, err := c.bw.Write(payload); err != nil {
		return err
	}
	return c.bw.Flush()
}

// ReadLoop consumes client frames until the peer closes or sends an invalid frame.
//
// It runs in its own goroutine. The returned channel is closed exactly once, which is the
// disconnect signal the stream handler selects on. Text and binary payloads are discarded:
// this endpoint is server-to-client only, so a client that sends content cannot influence
// the stream.
func (c *websocketConn) ReadLoop() <-chan struct{} {
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		defer c.close()
		for {
			opcode, payload, err := c.readFrame()
			if err != nil {
				return
			}
			switch opcode {
			case opcodeClose:
				c.writeClose(1000, "")
				return
			case opcodePing:
				if err := c.writePong(payload); err != nil {
					return
				}
			case opcodeContinuation, opcodeText, opcodeBinary, opcodePong:
				// Content is ignored. A continuation frame is accepted only to keep the
				// connection state machine from treating it as a protocol error; this
				// endpoint never asks the client to send data.
			default:
				c.writeClose(1002, "unsupported opcode")
				return
			}
		}
	}()
	return closed
}

// readFrame reads one client frame and unmasks it.
func (c *websocketConn) readFrame() (byte, []byte, error) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(c.br, header); err != nil {
		return 0, nil, err
	}
	opcode := header[0] & 0x0F
	masked := header[1]&0x80 != 0
	if !masked {
		return 0, nil, errWebSocketProtocol
	}
	length := uint64(header[1] & 0x7F)
	switch length {
	case 126:
		extended := make([]byte, 2)
		if _, err := io.ReadFull(c.br, extended); err != nil {
			return 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(extended))
	case 127:
		extended := make([]byte, 8)
		if _, err := io.ReadFull(c.br, extended); err != nil {
			return 0, nil, err
		}
		length = binary.BigEndian.Uint64(extended)
	}
	if length > maxWebSocketPayload {
		return 0, nil, errWebSocketTooLarge
	}
	if opcode >= opcodeClose && length > maxWebSocketControlPayload {
		return 0, nil, errWebSocketProtocol
	}
	mask := make([]byte, 4)
	if _, err := io.ReadFull(c.br, mask); err != nil {
		return 0, nil, err
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(c.br, payload); err != nil {
		return 0, nil, err
	}
	for index := range payload {
		payload[index] ^= mask[index%4]
	}
	return opcode, payload, nil
}

// close closes the underlying connection once.
func (c *websocketConn) close() {
	c.once.Do(func() {
		_ = c.conn.Close()
	})
}

// Close closes the connection from the handler.
func (c *websocketConn) Close() {
	c.writeClose(1000, "")
	c.close()
}
