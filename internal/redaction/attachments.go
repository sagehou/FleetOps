package redaction

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/sagehou/FleetOps/internal/domain"
)

// Attachment validation: type allowlist, magic bytes, bounds and safe opening.
//
// Four checks run for every attachment and all four must pass:
//
//  1. the relative path is traversal-free and uses a bounded character set;
//  2. the declared type is on the closed allowlist and the extension matches it;
//  3. the bytes actually begin like the declared type — a renamed executable is an unknown type;
//  4. the size is within the per-file 50 MB bound and the per-package 200 MB budget.
//
// An unknown type is refused, never admitted: the allowlist is the admission rule, not a warning.
// Symlinks and special device files are refused at the filesystem boundary as well as at the path
// validator, because a regular-looking name can be swapped for either between validation and read.

// Attachment bounds from the baseline.
const (
	// MaxAttachmentBytes is the per-file ceiling (50 MB).
	MaxAttachmentBytes int64 = 50 << 20
	// MaxTotalAttachmentBytes is the per-package attachment budget (200 MB).
	MaxTotalAttachmentBytes int64 = 200 << 20
)

// AttachmentKind classifies the filesystem entry an attachment came from.
type AttachmentKind string

// Declared attachment kinds.
const (
	AttachmentKindRegular AttachmentKind = "regular"
	AttachmentKindSymlink AttachmentKind = "symlink"
	AttachmentKindDevice  AttachmentKind = "device"
	AttachmentKindOther   AttachmentKind = "other"
)

// AttachmentType is one entry on the type allowlist.
type AttachmentType struct {
	// ID is the stable declared type recorded in the manifest.
	ID string
	// Extensions are the lowercase extensions with a leading dot that name this type.
	Extensions []string
	// Detect inspects the leading bytes and reports whether they are consistent with the type.
	Detect func(header []byte, content []byte) bool
}

// attachmentTypes is the closed allowlist. Order is not significant; lookups use the maps below.
var attachmentTypes = []AttachmentType{
	{ID: "text/plain", Extensions: []string{".txt", ".log"}, Detect: detectText},
	{ID: "text/csv", Extensions: []string{".csv"}, Detect: detectText},
	{ID: "application/json", Extensions: []string{".json"}, Detect: detectJSON},
	{ID: "application/pdf", Extensions: []string{".pdf"}, Detect: func(header, _ []byte) bool {
		return bytes.HasPrefix(header, []byte("%PDF-"))
	}},
	{ID: "image/png", Extensions: []string{".png"}, Detect: func(header, _ []byte) bool {
		return bytes.HasPrefix(header, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})
	}},
	{ID: "image/jpeg", Extensions: []string{".jpg", ".jpeg"}, Detect: func(header, _ []byte) bool {
		return len(header) >= 3 && header[0] == 0xff && header[1] == 0xd8 && header[2] == 0xff
	}},
	{ID: "application/gzip", Extensions: []string{".gz"}, Detect: func(header, _ []byte) bool {
		return bytes.HasPrefix(header, []byte{0x1f, 0x8b})
	}},
	{ID: "application/zip", Extensions: []string{".zip"}, Detect: func(header, _ []byte) bool {
		return len(header) >= 4 && header[0] == 'P' && header[1] == 'K' &&
			(header[2] == 0x03 || header[2] == 0x05 || header[2] == 0x07) &&
			(header[3] == 0x04 || header[3] == 0x06 || header[3] == 0x08)
	}},
	{ID: "application/x-tar", Extensions: []string{".tar"}, Detect: func(_, content []byte) bool {
		// POSIX tar marks a header with "ustar" at offset 257.
		return len(content) >= 262 && bytes.Equal(content[257:262], []byte("ustar"))
	}},
}

// attachmentTypeByID indexes the allowlist.
var attachmentTypeByID = func() map[string]AttachmentType {
	index := make(map[string]AttachmentType, len(attachmentTypes))
	for _, entry := range attachmentTypes {
		index[entry.ID] = entry
	}
	return index
}()

// attachmentTypeByExtension indexes extensions to their declared type.
var attachmentTypeByExtension = func() map[string]string {
	index := make(map[string]string)
	for _, entry := range attachmentTypes {
		for _, extension := range entry.Extensions {
			index[extension] = entry.ID
		}
	}
	return index
}()

// AllowedAttachmentTypes returns the declared type identifiers in catalogue order.
func AllowedAttachmentTypes() []string {
	out := make([]string, 0, len(attachmentTypes))
	for _, entry := range attachmentTypes {
		out = append(out, entry.ID)
	}
	return out
}

// AttachmentInput is one attachment candidate before validation.
type AttachmentInput struct {
	ID           string
	Path         string
	DeclaredType string
	// SizeBytes is the adapter's declaration. It is not trusted: validation measures Content, refuses
	// a disagreement and fills this in from the bytes when it was omitted.
	SizeBytes int64
	Content   []byte
	// Kind is the filesystem entry kind when the candidate came from disk. An empty value is
	// treated as a regular file for an in-memory upload.
	Kind AttachmentKind
}

// ValidatedAttachment is an accepted attachment ready for redaction or scanning.
type ValidatedAttachment struct {
	ID            string
	Path          string
	DeclaredType  string
	DetectedType  string
	SizeBytes     int64
	ContentDigest string
	Content       []byte
}

// AttachmentError classifies a validation refusal by its stable reason.
type AttachmentError struct {
	Reason string
	Err    error
}

// Error implements error.
func (e *AttachmentError) Error() string { return e.Err.Error() }

// Unwrap exposes the wrapped cause.
func (e *AttachmentError) Unwrap() error { return e.Err }

// Stable refusal reasons. They are machine identifiers, never localized.
const (
	AttachmentReasonPathInvalid       = "path_invalid"
	AttachmentReasonTypeNotAllowed    = "type_not_allowed"
	AttachmentReasonTypeMismatch      = "type_mismatch"
	AttachmentReasonExtensionMismatch = "extension_mismatch"
	AttachmentReasonTooLarge          = "too_large"
	AttachmentReasonBudgetExceeded    = "budget_exceeded"
	AttachmentReasonNotRegular        = "not_regular"
	AttachmentReasonUnrecognized      = "unrecognized_type"
	AttachmentReasonSizeMismatch      = "size_mismatch"
	AttachmentReasonContentRequired   = "content_required"
)

// ValidateAttachment checks one attachment candidate against all four rules.
func ValidateAttachment(input AttachmentInput) (ValidatedAttachment, error) {
	if strings.TrimSpace(input.ID) == "" {
		return ValidatedAttachment{}, refusal(AttachmentReasonPathInvalid, errors.New("an attachment id is required"))
	}
	if err := domain.ValidateAttachmentPath(input.Path); err != nil {
		return ValidatedAttachment{}, refusal(AttachmentReasonPathInvalid, err)
	}
	switch input.Kind {
	case "", AttachmentKindRegular:
	case AttachmentKindSymlink:
		return ValidatedAttachment{}, refusal(AttachmentReasonNotRegular, errors.New("a symbolic link is refused"))
	case AttachmentKindDevice:
		return ValidatedAttachment{}, refusal(AttachmentReasonNotRegular, errors.New("a device or special file is refused"))
	default:
		return ValidatedAttachment{}, refusal(AttachmentReasonNotRegular, errors.New("only a regular file may be an attachment"))
	}
	// The size is always taken from the bytes, never from the declaration. A declared size is an
	// assertion by an untrusted adapter, and trusting it here would let a caller under-report its own
	// attachments and slip past the per-file and per-package budget below.
	if input.Content == nil {
		// A metadata-only candidate cannot be validated: there are no bytes to detect, digest or
		// scan, so accepting it would mean trusting the declared type and size by themselves.
		return ValidatedAttachment{}, refusal(AttachmentReasonContentRequired,
			errors.New("attachment content is required"))
	}
	actualSize := int64(len(input.Content))
	if actualSize == 0 {
		return ValidatedAttachment{}, refusal(AttachmentReasonContentRequired,
			fmt.Errorf("attachment %q is empty", input.Path))
	}
	if input.SizeBytes != 0 && input.SizeBytes != actualSize {
		return ValidatedAttachment{}, refusal(AttachmentReasonSizeMismatch,
			fmt.Errorf("attachment %q declares %d bytes but carries %d",
				input.Path, input.SizeBytes, actualSize))
	}
	input.SizeBytes = actualSize
	if actualSize > MaxAttachmentBytes {
		return ValidatedAttachment{}, refusal(AttachmentReasonTooLarge,
			fmt.Errorf("attachment %q content is %d bytes, above the %d byte per-file limit",
				input.Path, actualSize, MaxAttachmentBytes))
	}

	declared := strings.TrimSpace(input.DeclaredType)
	if _, known := attachmentTypeByID[declared]; !known {
		// Default deny: an undeclared type is refused, not guessed from the bytes.
		return ValidatedAttachment{}, refusal(AttachmentReasonTypeNotAllowed,
			fmt.Errorf("attachment type %q is not on the allowlist", declared))
	}
	extension := strings.ToLower(path.Ext(input.Path))
	if extension == "" {
		return ValidatedAttachment{}, refusal(AttachmentReasonExtensionMismatch,
			fmt.Errorf("attachment %q has no extension to match its declared type", input.Path))
	}
	if attachmentTypeByExtension[extension] != declared {
		return ValidatedAttachment{}, refusal(AttachmentReasonExtensionMismatch,
			fmt.Errorf("attachment %q extension %q does not match declared type %q",
				input.Path, extension, declared))
	}
	detected := detectAttachmentType(input.Content)
	if detected == "" {
		// Content that matches no signature is refused either way. It is described as a type
		// mismatch when the declared type claims to be text but the bytes are binary, because
		// that is the shape an operator can act on: a renamed executable, not a new format.
		if isTextType(declared) && !isTextContent(input.Content) {
			return ValidatedAttachment{}, refusal(AttachmentReasonTypeMismatch,
				fmt.Errorf("attachment %q is declared %q but its bytes are binary", input.Path, declared))
		}
		return ValidatedAttachment{}, refusal(AttachmentReasonUnrecognized,
			fmt.Errorf("attachment %q content does not match any allowed type", input.Path))
	}
	if !typeIsCompatible(declared, detected) {
		return ValidatedAttachment{}, refusal(AttachmentReasonTypeMismatch,
			fmt.Errorf("attachment %q is declared %q but its bytes are %q",
				input.Path, declared, detected))
	}
	if detected != declared {
		// The bytes are text but the declared type names the finer text family member; the
		// extension check above already tied the declaration to one extension, so the detected
		// value is reported as the declared one to avoid a second, conflicting label.
		detected = declared
	}
	return ValidatedAttachment{
		ID:            input.ID,
		Path:          input.Path,
		DeclaredType:  declared,
		DetectedType:  detected,
		SizeBytes:     input.SizeBytes,
		ContentDigest: digestBytes(input.Content),
		Content:       input.Content,
	}, nil
}

// isTextType reports whether a declared type is a plain or CSV text member.
//
// It is used only for the binary-content refusal, where a JSON declaration is equally wrong.
func isTextType(declared string) bool {
	return isTextFamily(declared)
}

// isTextContent reports whether bytes are plausible text.
func isTextContent(content []byte) bool {
	return bytes.IndexByte(content, 0) < 0 && utf8.Valid(content)
}

// typeIsCompatible reports whether detected bytes may satisfy a declared type.
//
// Text is a family rather than a single type: `text/plain`, `text/csv` and `application/json` all
// describe UTF-8 content, and the extension (checked separately) is what distinguishes them. A log
// file of JSON lines declared as `text/plain` is therefore legitimate. Every binary declaration must
// match the bytes exactly, so a PNG declared as JSON is still refused.
func typeIsCompatible(declared, detected string) bool {
	if declared == detected {
		return true
	}
	return isTextFamily(declared) && isTextFamily(detected)
}

// isTextFamily reports whether a type describes UTF-8 content.
func isTextFamily(mediaType string) bool {
	switch mediaType {
	case "text/plain", "text/csv", "application/json":
		return true
	default:
		return false
	}
}

// ValidateTotalBudget checks the summed attachment size against the per-package ceiling.
func ValidateTotalBudget(sizes []int64) error {
	var total int64
	for _, size := range sizes {
		if size < 0 {
			return refusal(AttachmentReasonTooLarge, errors.New("attachment size must not be negative"))
		}
		total += size
	}
	if total > MaxTotalAttachmentBytes {
		return refusal(AttachmentReasonBudgetExceeded,
			fmt.Errorf("attachments total %d bytes, above the %d byte package budget",
				total, MaxTotalAttachmentBytes))
	}
	return nil
}

// detectAttachmentType identifies the type from magic bytes and content shape.
//
// It never consults the file extension: the extension is caller-supplied and is checked against
// this result, not the other way round. A payload that starts like a known binary but is declared
// as text is therefore reported as a mismatch.
func detectAttachmentType(content []byte) string {
	header := content
	if len(header) > 4096 {
		header = header[:4096]
	}
	// Binary signatures are checked before text heuristics so an executable renamed to .txt is
	// reported as unrecognized binary rather than accepted as text.
	if len(header) == 0 {
		return "text/plain"
	}
	for _, entry := range attachmentTypes {
		if entry.ID == "text/plain" || entry.ID == "text/csv" {
			continue
		}
		if entry.Detect(header, content) {
			return entry.ID
		}
	}
	if detectJSON(header, content) {
		return "application/json"
	}
	// A NUL byte or invalid UTF-8 in the head of the file is a binary this build does not allow.
	if bytes.IndexByte(header, 0) >= 0 || !utf8.Valid(header) {
		// A truncated multi-byte rune at the header boundary is not binary; check the full content
		// before refusing on UTF-8 grounds.
		if len(content) > len(header) && bytes.IndexByte(header, 0) < 0 && utf8.Valid(content) {
			return "text/plain"
		}
		return ""
	}
	if detectText(header, content) {
		return "text/plain"
	}
	return ""
}

// detectText reports whether the content is valid UTF-8 without NUL bytes.
func detectText(header, content []byte) bool {
	if bytes.IndexByte(header, 0) >= 0 {
		return false
	}
	return utf8.Valid(content)
}

// detectJSON reports whether the trimmed content is a JSON object or array.
//
// It checks the shape rather than parsing: the validator's job is type admission, and a malformed
// JSON file declared as JSON is still a JSON document whose contents are redacted as text.
func detectJSON(header, content []byte) bool {
	trimmed := bytes.TrimSpace(content)
	if len(trimmed) == 0 {
		return false
	}
	if trimmed[0] != '{' && trimmed[0] != '[' {
		return false
	}
	if !utf8.Valid(content) || bytes.IndexByte(header, 0) >= 0 {
		return false
	}
	return bytes.HasSuffix(bytes.TrimSpace(content), []byte("}")) ||
		bytes.HasSuffix(bytes.TrimSpace(content), []byte("]"))
}

// InspectAttachmentFile validates one file below root without following a symlink.
//
// It opens the path with O_NOFOLLOW, verifies the opened descriptor is the same regular file Lstat
// reported, reads at most the per-file bound and detects the type from the bytes. The returned
// entry is fully validated, so a caller can scan it without a second identity check.
func InspectAttachmentFile(root, relative, declaredType, id string) (ValidatedAttachment, error) {
	if err := domain.ValidateAttachmentPath(relative); err != nil {
		return ValidatedAttachment{}, refusal(AttachmentReasonPathInvalid, err)
	}
	full := filepath.Join(root, filepath.FromSlash(relative))
	if err := ensureInside(root, full); err != nil {
		return ValidatedAttachment{}, refusal(AttachmentReasonPathInvalid, err)
	}
	full, info, err := inspectPathSegments(root, relative)
	if err != nil {
		return ValidatedAttachment{}, err
	}
	file, err := os.OpenFile(full, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return ValidatedAttachment{}, refusal(AttachmentReasonNotRegular, err)
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil {
		return ValidatedAttachment{}, refusal(AttachmentReasonNotRegular, err)
	}
	if !os.SameFile(info, opened) {
		return ValidatedAttachment{}, refusal(AttachmentReasonNotRegular,
			errors.New("the file changed identity while it was opened"))
	}
	if opened.Size() > MaxAttachmentBytes {
		return ValidatedAttachment{}, refusal(AttachmentReasonTooLarge,
			fmt.Errorf("attachment %q is %d bytes, above the %d byte per-file limit",
				relative, opened.Size(), MaxAttachmentBytes))
	}
	content, err := io.ReadAll(io.LimitReader(file, MaxAttachmentBytes+1))
	if err != nil {
		return ValidatedAttachment{}, refusal(AttachmentReasonNotRegular, err)
	}
	if int64(len(content)) > MaxAttachmentBytes {
		return ValidatedAttachment{}, refusal(AttachmentReasonTooLarge,
			fmt.Errorf("attachment %q exceeds the %d byte per-file limit", relative, MaxAttachmentBytes))
	}
	return ValidateAttachment(AttachmentInput{
		ID:           id,
		Path:         relative,
		DeclaredType: declaredType,
		SizeBytes:    int64(len(content)),
		Content:      content,
		Kind:         AttachmentKindRegular,
	})
}

// ensureInside refuses a path that escapes root after cleaning.
func ensureInside(root, full string) error {
	relative, err := filepath.Rel(root, full)
	if err != nil {
		return err
	}
	if relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return errors.New("an attachment path escapes the attachment root")
	}
	return nil
}

// inspectPathSegments walks every component below root with Lstat and returns the final file.
//
// Checking only the final component is not enough: a symlinked parent directory is followed by
// every later syscall, so `notes` pointing at `/etc` would make `notes/shadow.txt` open a file
// outside the attachment root even though the last component is not a link. The walk mirrors the
// #19 log-file rule: an intermediate component must be a real directory, and the final component
// must be a regular file that is not a link and not a device, pipe or socket.
func inspectPathSegments(root, relative string) (string, os.FileInfo, error) {
	full := filepath.Join(root, filepath.FromSlash(relative))
	segments := strings.Split(relative, "/")
	current := root
	var final os.FileInfo
	for index, segment := range segments {
		current = filepath.Join(current, segment)
		info, err := os.Lstat(current)
		if err != nil {
			return "", nil, refusal(AttachmentReasonNotRegular, err)
		}
		last := index == len(segments)-1
		if info.Mode()&os.ModeSymlink != 0 {
			if last {
				return "", nil, refusal(AttachmentReasonNotRegular, errors.New("a symbolic link is refused"))
			}
			return "", nil, refusal(AttachmentReasonPathInvalid,
				errors.New("an attachment path component is a symbolic link"))
		}
		if !last {
			if !info.IsDir() {
				return "", nil, refusal(AttachmentReasonPathInvalid,
					errors.New("an attachment path component is not a directory"))
			}
			continue
		}
		switch {
		case info.Mode()&os.ModeDevice != 0, info.Mode()&os.ModeNamedPipe != 0,
			info.Mode()&os.ModeSocket != 0:
			return "", nil, refusal(AttachmentReasonNotRegular,
				errors.New("a device or special file is refused"))
		case !info.Mode().IsRegular():
			return "", nil, refusal(AttachmentReasonNotRegular,
				errors.New("only a regular file may be an attachment"))
		}
		final = info
	}
	return full, final, nil
}

// refusal wraps a stable reason and its cause.
func refusal(reason string, cause error) error {
	return &AttachmentError{Reason: reason, Err: fmt.Errorf("%w: %w", domain.ErrRedactionInvalid, cause)}
}

// DigestBytes renders the SHA-256 of a payload as lowercase hex.
//
// It is exported so a caller presenting quarantined bytes for a rescan can be held to the digest the
// quarantine recorded, without duplicating the hashing convention.
func DigestBytes(payload []byte) string { return digestBytes(payload) }

// RefusalReason reports the stable reason of an attachment refusal, if the error is one.
func RefusalReason(err error) string {
	var target *AttachmentError
	if errors.As(err, &target) {
		return target.Reason
	}
	return ""
}
