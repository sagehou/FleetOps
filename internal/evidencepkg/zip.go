package evidencepkg

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
)

// A bounded ZIP writer and reader.
//
// Go's archive/zip has no AES support and no way to hand it a pre-encrypted payload, so the
// writer here emits the small, fixed subset of the format an evidence package needs: stored or
// deflated entries, optional WinZip AES-256, a central directory and a single-disk end record.
// ZIP64 is deliberately not implemented; a package that would need it is refused with a clear
// error rather than written into an archive a reader would misparse. The bounded budgets #45
// already enforces (50 MB per file, 200 MB per package) are far below that ceiling.

const (
	localHeaderSignature   = 0x04034b50
	centralHeaderSignature = 0x02014b50
	directoryEndSignature  = 0x06054b50

	methodStore   = 0
	methodDeflate = 8

	flagEncrypted = 0x0001
	flagUTF8      = 0x0800

	versionDefault = 20
	versionAES     = 51
	versionMadeBy  = 51

	// maxArchiveBytes is the largest size the non-ZIP64 format can describe.
	maxArchiveBytes = 0xFFFFFFFF
	// maxEntries is the largest entry count the non-ZIP64 format can describe.
	maxEntries = 0xFFFF
)

// zipEntry is one file to write.
type zipEntry struct {
	Name     string
	Content  []byte
	Modified time.Time
}

// zipRecord is the central-directory state of one written entry.
type zipRecord struct {
	name             string
	versionNeeded    uint16
	flags            uint16
	method           uint16
	clock            uint16
	date             uint16
	crc              uint32
	compressedSize   uint64
	uncompressedSize uint64
	localOffset      uint64
	extra            []byte
}

// zipWriter builds one archive in memory.
type zipWriter struct {
	buffer     bytes.Buffer
	records    []zipRecord
	passphrase string
}

// newZIPWriter creates a writer for one package format.
//
// An empty password writes an unencrypted archive; a non-empty one encrypts every entry. The
// choice is made once for the whole package, so a package can never mix encrypted and plain
// entries by mistake.
func newZIPWriter(passphrase string) *zipWriter {
	return &zipWriter{passphrase: passphrase}
}

// add writes one entry.
func (w *zipWriter) add(entry zipEntry) error {
	if err := validateEntryName(entry.Name); err != nil {
		return err
	}
	if len(w.records) >= maxEntries {
		return fmt.Errorf("%w: %d entries is the non-ZIP64 ceiling", ErrLimit, maxEntries)
	}
	if int64(len(entry.Content)) > maxArchiveBytes {
		return fmt.Errorf("%w: entry %q is larger than the non-ZIP64 ceiling", ErrLimit, entry.Name)
	}
	compressed, err := deflate(entry.Content)
	if err != nil {
		return fmt.Errorf("compress entry %q: %w", entry.Name, err)
	}
	payload := compressed
	crc := crc32.ChecksumIEEE(entry.Content)
	flags := uint16(flagUTF8)
	method := uint16(methodDeflate)
	versionNeeded := uint16(versionDefault)
	var extra []byte
	if w.passphrase != "" {
		sealed, sealErr := sealAES256(compressed, w.passphrase)
		if sealErr != nil {
			return fmt.Errorf("encrypt entry %q: %w", entry.Name, sealErr)
		}
		payload = sealed
		// AE-2 stores no plaintext CRC; the HMAC in the entry is the integrity check.
		crc = 0
		flags |= flagEncrypted
		method = aesCompressionMethod
		extra = aesExtraField(methodDeflate)
		versionNeeded = versionAES
	}
	if int64(len(payload)) > maxArchiveBytes {
		return fmt.Errorf("%w: entry %q grew past the non-ZIP64 ceiling", ErrLimit, entry.Name)
	}
	offset := w.buffer.Len()
	total := int64(offset) + 30 + int64(len(entry.Name)) + int64(len(extra)) + int64(len(payload))
	if total > maxArchiveBytes {
		return fmt.Errorf("%w: the archive would exceed the non-ZIP64 ceiling", ErrLimit)
	}

	clock, date := dosDateTime(entry.Modified)
	local := make([]byte, 30)
	binary.LittleEndian.PutUint32(local[0:], localHeaderSignature)
	binary.LittleEndian.PutUint16(local[4:], versionNeeded)
	binary.LittleEndian.PutUint16(local[6:], flags)
	binary.LittleEndian.PutUint16(local[8:], method)
	binary.LittleEndian.PutUint16(local[10:], clock)
	binary.LittleEndian.PutUint16(local[12:], date)
	binary.LittleEndian.PutUint32(local[14:], crc)
	binary.LittleEndian.PutUint32(local[18:], uint32(len(payload)))
	binary.LittleEndian.PutUint32(local[22:], uint32(len(entry.Content)))
	binary.LittleEndian.PutUint16(local[26:], uint16(len(entry.Name)))
	binary.LittleEndian.PutUint16(local[28:], uint16(len(extra)))

	w.buffer.Write(local)
	w.buffer.WriteString(entry.Name)
	w.buffer.Write(extra)
	w.buffer.Write(payload)
	w.records = append(w.records, zipRecord{
		name:             entry.Name,
		versionNeeded:    versionNeeded,
		flags:            flags,
		method:           method,
		clock:            clock,
		date:             date,
		crc:              crc,
		compressedSize:   uint64(len(payload)),
		uncompressedSize: uint64(len(entry.Content)),
		localOffset:      uint64(offset),
		extra:            extra,
	})
	return nil
}

// payloadDigest returns the SHA-256 and size of everything written so far.
//
// The manifest records this value. It cannot record the digest of the complete archive, because
// the manifest is inside that archive and no file can contain its own hash; the complete-file
// digest is delivered in the external `.sha256` sidecar instead.
func (w *zipWriter) payloadDigest() (string, int64) {
	payload := w.buffer.Bytes()
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:]), int64(len(payload))
}

// close writes the central directory and the end record.
func (w *zipWriter) finish() ([]byte, error) {
	centralOffset := w.buffer.Len()
	for _, record := range w.records {
		header := make([]byte, 46)
		binary.LittleEndian.PutUint32(header[0:], centralHeaderSignature)
		binary.LittleEndian.PutUint16(header[4:], versionMadeBy)
		binary.LittleEndian.PutUint16(header[6:], record.versionNeeded)
		binary.LittleEndian.PutUint16(header[8:], record.flags)
		binary.LittleEndian.PutUint16(header[10:], record.method)
		binary.LittleEndian.PutUint16(header[12:], record.clock)
		binary.LittleEndian.PutUint16(header[14:], record.date)
		binary.LittleEndian.PutUint32(header[16:], record.crc)
		binary.LittleEndian.PutUint32(header[20:], uint32(record.compressedSize))
		binary.LittleEndian.PutUint32(header[24:], uint32(record.uncompressedSize))
		binary.LittleEndian.PutUint16(header[28:], uint16(len(record.name)))
		binary.LittleEndian.PutUint16(header[30:], uint16(len(record.extra)))
		binary.LittleEndian.PutUint32(header[42:], uint32(record.localOffset))
		w.buffer.Write(header)
		w.buffer.WriteString(record.name)
		w.buffer.Write(record.extra)
	}
	centralSize := w.buffer.Len() - centralOffset
	if int64(centralSize) > maxArchiveBytes || int64(centralOffset) > maxArchiveBytes {
		return nil, fmt.Errorf("%w: the central directory exceeds the non-ZIP64 ceiling", ErrLimit)
	}
	end := make([]byte, 22)
	binary.LittleEndian.PutUint32(end[0:], directoryEndSignature)
	binary.LittleEndian.PutUint16(end[8:], uint16(len(w.records)))
	binary.LittleEndian.PutUint16(end[10:], uint16(len(w.records)))
	binary.LittleEndian.PutUint32(end[12:], uint32(centralSize))
	binary.LittleEndian.PutUint32(end[16:], uint32(centralOffset))
	w.buffer.Write(end)
	return w.buffer.Bytes(), nil
}

// deflate compresses one entry.
func deflate(content []byte) ([]byte, error) {
	var buffer bytes.Buffer
	writer, err := flate.NewWriter(&buffer, flate.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := writer.Write(content); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

// inflate decompresses one entry.
func inflate(payload []byte) ([]byte, error) {
	reader := flate.NewReader(bytes.NewReader(payload))
	defer func() { _ = reader.Close() }()
	return io.ReadAll(reader)
}

// dosDateTime renders an instant as the DOS date and time a ZIP header carries.
//
// The value is taken in UTC so a package built from the same inputs is byte-identical on every
// machine, and a pre-1980 instant is clamped to the DOS epoch rather than encoded as a negative
// year.
func dosDateTime(instant time.Time) (uint16, uint16) {
	if instant.Before(time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)) {
		instant = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	instant = instant.UTC()
	clock := uint16(instant.Hour())<<11 | uint16(instant.Minute())<<5 | uint16(instant.Second()/2)
	date := uint16(instant.Year()-1980)<<9 | uint16(instant.Month())<<5 | uint16(instant.Day())
	return clock, date
}

// validateEntryName checks one archive name is a safe, standard relative path.
func validateEntryName(name string) error {
	switch name {
	case ReadmeName, ManifestName:
		return nil
	}
	if err := domain.ValidateAttachmentPath(name); err != nil {
		return refuse(ReasonLayout, "entry %q: %v", name, err)
	}
	directory := strings.SplitN(name, "/", 2)[0]
	if !isStandardDirectory(directory) {
		return refuse(ReasonLayout,
			"entry %q is not inside one of the standard evidence directories", name)
	}
	return nil
}

// endRecord is the parsed end-of-central-directory value.
type endRecord struct {
	count  int
	size   int64
	offset int64
}

// openArchive reads every entry, decrypting them when password is supplied.
//
// It is all-or-nothing: the first failed header, authentication code, decompression or CRC
// returns an error and no entries, so a caller can never act on a partly accepted archive.
func openArchive(data []byte, passphrase string) ([]Entry, error) {
	end, err := findDirectoryEnd(data)
	if err != nil {
		return nil, err
	}
	records, err := readCentralDirectory(data, end)
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, 0, len(records))
	seen := make(map[string]struct{}, len(records))
	for _, record := range records {
		if _, duplicate := seen[record.name]; duplicate {
			return nil, integrityFailure("duplicate_entry",
				"the archive stores entry %q twice", record.name)
		}
		seen[record.name] = struct{}{}
		content, readErr := readEntry(data, record, passphrase)
		if readErr != nil {
			return nil, readErr
		}
		entries = append(entries, Entry{Name: record.name, Content: content})
	}
	return entries, nil
}

// findDirectoryEnd locates the single end record.
func findDirectoryEnd(data []byte) (endRecord, error) {
	if len(data) < 22 {
		return endRecord{}, integrityFailure("archive_too_short",
			"the archive is %d bytes and cannot hold a ZIP directory", len(data))
	}
	lowest := len(data) - 22 - 0xFFFF
	if lowest < 0 {
		lowest = 0
	}
	for index := len(data) - 22; index >= lowest; index-- {
		if binary.LittleEndian.Uint32(data[index:]) != directoryEndSignature {
			continue
		}
		comment := int(binary.LittleEndian.Uint16(data[index+20:]))
		if index+22+comment != len(data) {
			continue
		}
		return endRecord{
			count:  int(binary.LittleEndian.Uint16(data[index+10:])),
			size:   int64(binary.LittleEndian.Uint32(data[index+12:])),
			offset: int64(binary.LittleEndian.Uint32(data[index+16:])),
		}, nil
	}
	return endRecord{}, integrityFailure("archive_end_missing",
		"the ZIP end-of-central-directory record is missing")
}

// readCentralDirectory parses every central-directory header.
func readCentralDirectory(data []byte, end endRecord) ([]zipRecord, error) {
	if end.offset < 0 || end.size < 0 || end.offset+end.size > int64(len(data)) {
		return nil, integrityFailure("central_directory_out_of_bounds",
			"the central directory is outside the archive")
	}
	records := make([]zipRecord, 0, end.count)
	position := end.offset
	for index := 0; index < end.count; index++ {
		if position+46 > int64(len(data)) {
			return nil, integrityFailure("central_directory_truncated",
				"central-directory entry %d is truncated", index)
		}
		if binary.LittleEndian.Uint32(data[position:]) != centralHeaderSignature {
			return nil, integrityFailure("central_directory_invalid",
				"central-directory entry %d has no header signature", index)
		}
		nameLength := int64(binary.LittleEndian.Uint16(data[position+28:]))
		extraLength := int64(binary.LittleEndian.Uint16(data[position+30:]))
		commentLength := int64(binary.LittleEndian.Uint16(data[position+32:]))
		next := position + 46 + nameLength + extraLength + commentLength
		if next > int64(len(data)) {
			return nil, integrityFailure("central_directory_truncated",
				"central-directory entry %d extends past the archive", index)
		}
		nameStart := position + 46
		extraStart := nameStart + nameLength
		records = append(records, zipRecord{
			name:             string(data[nameStart:extraStart]),
			versionNeeded:    binary.LittleEndian.Uint16(data[position+6:]),
			flags:            binary.LittleEndian.Uint16(data[position+8:]),
			method:           binary.LittleEndian.Uint16(data[position+10:]),
			clock:            binary.LittleEndian.Uint16(data[position+12:]),
			date:             binary.LittleEndian.Uint16(data[position+14:]),
			crc:              binary.LittleEndian.Uint32(data[position+16:]),
			compressedSize:   uint64(binary.LittleEndian.Uint32(data[position+20:])),
			uncompressedSize: uint64(binary.LittleEndian.Uint32(data[position+24:])),
			localOffset:      uint64(binary.LittleEndian.Uint32(data[position+42:])),
			extra:            append([]byte(nil), data[extraStart:extraStart+extraLength]...),
		})
		position = next
	}
	return records, nil
}

// readEntry extracts, decrypts and verifies one entry.
func readEntry(data []byte, record zipRecord, passphrase string) ([]byte, error) {
	offset := int64(record.localOffset)
	if offset < 0 || offset+30 > int64(len(data)) {
		return nil, integrityFailure("local_header_out_of_bounds",
			"entry %q starts outside the archive", record.name)
	}
	if binary.LittleEndian.Uint32(data[offset:]) != localHeaderSignature {
		return nil, integrityFailure("local_header_invalid",
			"entry %q has no local header signature", record.name)
	}
	nameLength := int64(binary.LittleEndian.Uint16(data[offset+26:]))
	extraLength := int64(binary.LittleEndian.Uint16(data[offset+28:]))
	start := offset + 30 + nameLength + extraLength
	if start < 0 || start+int64(record.compressedSize) > int64(len(data)) {
		return nil, integrityFailure("entry_out_of_bounds",
			"entry %q data is outside the archive", record.name)
	}
	payload := data[start : start+int64(record.compressedSize)]

	var content []byte
	if record.flags&flagEncrypted != 0 {
		if record.method != uint16(aesCompressionMethod) {
			return nil, integrityFailure("encryption_unsupported",
				"entry %q is encrypted with method %d, not WinZip AES", record.name, record.method)
		}
		version, strength, actualMethod, extraErr := parseAESExtra(record.extra)
		if extraErr != nil {
			return nil, extraErr
		}
		if version != aesVendorVersionAE2 {
			return nil, integrityFailure("aes_version_unsupported",
				"entry %q uses AES vendor version %d, not AE-2", record.name, version)
		}
		if strength != aesStrengthAES256 {
			return nil, integrityFailure("aes_strength_unsupported",
				"entry %q uses AES strength %d, not AES-256", record.name, strength)
		}
		plain, openErr := openAES256(payload, passphrase)
		if openErr != nil {
			return nil, openErr
		}
		decompressed, decompressErr := decompress(actualMethod, plain)
		if decompressErr != nil {
			return nil, fmt.Errorf("entry %q: %w", record.name, decompressErr)
		}
		content = decompressed
	} else {
		decompressed, decompressErr := decompress(record.method, payload)
		if decompressErr != nil {
			return nil, fmt.Errorf("entry %q: %w", record.name, decompressErr)
		}
		if crc32.ChecksumIEEE(decompressed) != record.crc {
			return nil, integrityFailure("crc_mismatch",
				"entry %q does not match its CRC-32", record.name)
		}
		content = decompressed
	}
	if uint64(len(content)) != record.uncompressedSize {
		return nil, integrityFailure("size_mismatch",
			"entry %q decompressed to %d bytes, not the recorded %d",
			record.name, len(content), record.uncompressedSize)
	}
	if err := validateEntryName(record.name); err != nil {
		return nil, integrityFailure("entry_name_invalid", "%v", err)
	}
	return content, nil
}

// decompress applies one declared compression method.
func decompress(method uint16, payload []byte) ([]byte, error) {
	switch method {
	case methodStore:
		return append([]byte(nil), payload...), nil
	case methodDeflate:
		return inflate(payload)
	default:
		return nil, integrityFailure("compression_unsupported",
			"unsupported compression method %d", method)
	}
}
