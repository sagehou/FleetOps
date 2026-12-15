package skills

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/sagehou/FleetOps/internal/domain"
)

// ParseBundle decodes and validates a declarative Skill bundle.
//
// The decoder is closed: an unknown field is an error, so a `script` or `command` key cannot ride
// along as data. Before decoding, the raw JSON tree is scanned for an executable field name; that
// gives the stable ErrSkillEmbeddedScript reason instead of a generic unknown-field diagnostic.
func ParseBundle(data []byte) (domain.SkillDeclaration, error) {
	if len(data) == 0 {
		return domain.SkillDeclaration{}, fmt.Errorf("%w: the bundle is empty", domain.ErrSkillDeclaration)
	}
	if len(data) > domain.SkillMaxBundleBytes {
		return domain.SkillDeclaration{}, fmt.Errorf("%w: the bundle exceeds %d bytes", domain.ErrSkillDeclaration, domain.SkillMaxBundleBytes)
	}
	var raw any
	if err := json.Unmarshal(data, &raw); err != nil {
		return domain.SkillDeclaration{}, fmt.Errorf("%w: the bundle is not valid JSON: %v", domain.ErrSkillDeclaration, err)
	}
	if err := rejectForbiddenSkillFields(raw); err != nil {
		return domain.SkillDeclaration{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var declaration domain.SkillDeclaration
	if err := decoder.Decode(&declaration); err != nil {
		return domain.SkillDeclaration{}, fmt.Errorf("%w: %v", domain.ErrSkillDeclaration, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return domain.SkillDeclaration{}, fmt.Errorf("%w: the bundle contains trailing data", domain.ErrSkillDeclaration)
	}
	if declaration.TemplateKind == "" {
		declaration.TemplateKind = domain.SkillTemplateInstance
	}
	if err := declaration.Validate(); err != nil {
		return domain.SkillDeclaration{}, err
	}
	return declaration, nil
}

// EncodeBundle renders the canonical declaration document used for a Web or CLI download.
func EncodeBundle(declaration domain.SkillDeclaration) ([]byte, error) {
	if err := declaration.Validate(); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(declaration)
	if err != nil {
		return nil, fmt.Errorf("encode skill bundle: %w", err)
	}
	encoded = append(encoded, '\n')
	return encoded, nil
}

func rejectForbiddenSkillFields(value any) error {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if domain.ForbiddenSkillField(key) {
				return fmt.Errorf("%w: forbidden declaration field %q", domain.ErrSkillEmbeddedScript, key)
			}
			if err := rejectForbiddenSkillFields(child); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range typed {
			if err := rejectForbiddenSkillFields(child); err != nil {
				return err
			}
		}
	}
	return nil
}
