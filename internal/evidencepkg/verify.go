package evidencepkg

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// Verification.
//
// Two digests exist and they answer two different questions:
//
//   - the complete-file SHA-256 (`Verify`) answers "is this the archive the exporter delivered?";
//     it is the value in the external `.sha256` sidecar and in the API/Web response;
//   - the package payload digest inside manifest.json (`VerifyManifest`) answers "do the entries
//     I can read match the manifest that shipped with them?".
//
// Verification is all-or-nothing. A failed check returns an IntegrityError and no entries, so a
// caller can never consume part of a package that failed its digest.

// Entry is one extracted file.
type Entry struct {
	Name    string
	Content []byte
}

// SidecarText renders the external `.sha256` sidecar.
//
// The format is the one sha256sum and every other checksum tool reads: the lowercase hex digest,
// two spaces, the archive filename, one newline. The sidecar is delivered next to the archive and
// is never stored inside it.
func SidecarText(archiveName, digest string) []byte {
	name := archiveName
	if strings.TrimSpace(name) == "" {
		name = "evidence.zip"
	}
	return []byte(fmt.Sprintf("%s  %s\n", digest, name))
}

// Verify checks the complete-file digest of an archive.
func Verify(data []byte, expected string) error {
	if !sha256Pattern.MatchString(expected) {
		return integrityFailure("digest_malformed",
			"the expected digest %q is not a lowercase hex SHA-256", expected)
	}
	sum := sha256.Sum256(data)
	actual := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return integrityFailure("package_digest_mismatch",
			"the archive is %s but the sidecar records %s", actual, expected)
	}
	return nil
}

// VerifyManifest checks the payload digest recorded in manifest.json.
//
// The passphrase is required for an AES package because the manifest itself is an encrypted
// entry; the digest covers every archive byte before the manifest's local header, so it can be
// checked against the bytes without trusting what the manifest lists.
func VerifyManifest(data []byte, passphrase string) error {
	entries, err := openArchive(data, passphrase)
	if err != nil {
		return err
	}
	var manifest Manifest
	found := false
	for _, entry := range entries {
		if entry.Name != ManifestName {
			continue
		}
		if unmarshalErr := json.Unmarshal(entry.Content, &manifest); unmarshalErr != nil {
			return integrityFailure("manifest_malformed",
				"manifest.json is not valid JSON: %v", unmarshalErr)
		}
		found = true
		break
	}
	if !found {
		return integrityFailure("manifest_missing", "the archive has no %s", ManifestName)
	}
	if err := manifest.Validate(); err != nil {
		return integrityFailure("manifest_invalid", "%v", err)
	}
	offset, err := manifestOffset(data)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data[:offset])
	actual := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(actual), []byte(manifest.Package.PayloadSHA256)) != 1 {
		return integrityFailure("payload_digest_mismatch",
			"the package payload is %s but manifest.json records %s",
			actual, manifest.Package.PayloadSHA256)
	}
	if manifest.Package.DigestScope != DigestScopePackagePayload {
		return integrityFailure("payload_scope_invalid",
			"manifest.json records digest scope %q, not %q",
			manifest.Package.DigestScope, DigestScopePackagePayload)
	}
	return nil
}

// Open reads every entry of an archive.
//
// Pass the password for an AES package and an empty string for a strict-redacted one. The archive
// is fully authenticated before any entry is returned.
func Open(data []byte, passphrase string) ([]Entry, error) {
	entries, err := openArchive(data, passphrase)
	if err != nil {
		return nil, err
	}
	return entries, nil
}

// Verify checks one built package against its own digest and manifest.
func (p Package) Verify(passphrase string) error {
	if err := Verify(p.Data, p.SHA256); err != nil {
		return err
	}
	return VerifyManifest(p.Data, passphrase)
}

// manifestOffset returns the archive offset of the manifest's local header.
func manifestOffset(data []byte) (int64, error) {
	end, err := findDirectoryEnd(data)
	if err != nil {
		return 0, err
	}
	records, err := readCentralDirectory(data, end)
	if err != nil {
		return 0, err
	}
	for _, record := range records {
		if record.name == ManifestName {
			return int64(record.localOffset), nil
		}
	}
	return 0, integrityFailure("manifest_missing", "the archive has no %s entry", ManifestName)
}
