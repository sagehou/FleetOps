package mcp

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
)

// JSON-Schema validation for tool arguments.
//
// The declared `inputSchema` is the contract a client reads, so it must also be the contract
// the server enforces. The supported subset is deliberately small — the schema shapes this
// surface actually uses: objects with declared properties, strings with enum/length bounds,
// integers and numbers with bounds, booleans and arrays of primitives. Unsupported keywords
// are ignored rather than treated as a pass, because a keyword the server does not implement
// must not silently widen or narrow the accepted set.
//
// Validation runs after MRTR fills a missing argument and after the declared-argument check,
// so the error a client sees names the same field it omitted or mistyped.

// validateArguments checks arguments against the advertised schema.
func validateArguments(schema map[string]any, arguments map[string]any) error {
	if schema == nil {
		return nil
	}
	return validateSchemaValue("arguments", schema, arguments)
}

// validateSchemaValue validates one value against one schema node.
func validateSchemaValue(path string, schema map[string]any, value any) error {
	if value == nil {
		return fmt.Errorf("argument %s must not be null", path)
	}
	if enum, ok := schema["enum"].([]string); ok {
		text, ok := value.(string)
		if !ok {
			return fmt.Errorf("argument %s must be a string", path)
		}
		for _, candidate := range enum {
			if candidate == text {
				return nil
			}
		}
		return fmt.Errorf("argument %s has an undeclared value", path)
	}
	if rawEnum, ok := schema["enum"].([]any); ok {
		for _, candidate := range rawEnum {
			if fmt.Sprint(candidate) == fmt.Sprint(value) {
				return nil
			}
		}
		return fmt.Errorf("argument %s has an undeclared value", path)
	}

	kind, _ := schema["type"].(string)
	switch kind {
	case "object":
		object, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("argument %s must be an object", path)
		}
		return validateObjectSchema(path, schema, object)
	case "string":
		text, ok := value.(string)
		if !ok {
			return fmt.Errorf("argument %s must be a string", path)
		}
		if minimum, ok := intKeyword(schema, "minLength"); ok && len(text) < minimum {
			return fmt.Errorf("argument %s is shorter than %d characters", path, minimum)
		}
		if maximum, ok := intKeyword(schema, "maxLength"); ok && len(text) > maximum {
			return fmt.Errorf("argument %s is longer than %d characters", path, maximum)
		}
		return nil
	case "integer":
		number, ok := numberKeyword(value)
		if !ok || math.Trunc(number) != number {
			return fmt.Errorf("argument %s must be an integer", path)
		}
		return validateNumberBounds(path, schema, number)
	case "number":
		number, ok := numberKeyword(value)
		if !ok {
			return fmt.Errorf("argument %s must be a number", path)
		}
		return validateNumberBounds(path, schema, number)
	case "boolean":
		if _, ok := value.(bool); !ok {
			return fmt.Errorf("argument %s must be a boolean", path)
		}
		return nil
	case "array":
		items, ok := value.([]any)
		if !ok {
			return fmt.Errorf("argument %s must be an array", path)
		}
		if maximum, ok := intKeyword(schema, "maxItems"); ok && len(items) > maximum {
			return fmt.Errorf("argument %s carries more than %d items", path, maximum)
		}
		if minimum, ok := intKeyword(schema, "minItems"); ok && len(items) < minimum {
			return fmt.Errorf("argument %s carries fewer than %d items", path, minimum)
		}
		if itemSchema, ok := schema["items"].(map[string]any); ok {
			for index, item := range items {
				if err := validateSchemaValue(fmt.Sprintf("%s[%d]", path, index), itemSchema, item); err != nil {
					return err
				}
			}
		}
		return nil
	case "":
		// A schema without a type is an unconstrained value. It still must not be null,
		// which the caller checked above.
		return nil
	default:
		return fmt.Errorf("argument %s uses an unsupported schema type %q", path, kind)
	}
}

// validateObjectSchema checks required members and declared properties.
func validateObjectSchema(path string, schema map[string]any, object map[string]any) error {
	properties, _ := schema["properties"].(map[string]any)
	if required, ok := schema["required"].([]string); ok {
		for _, name := range required {
			if _, present := object[name]; !present {
				return fmt.Errorf("argument %s.%s is required", path, name)
			}
		}
	}
	additionalAllowed := true
	if allowed, ok := schema["additionalProperties"].(bool); ok {
		additionalAllowed = allowed
	}
	// Sorted keys make the first refusal deterministic when a request carries several
	// undeclared members.
	keys := make([]string, 0, len(object))
	for name := range object {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	for _, name := range keys {
		rawSchema, declared := properties[name]
		if !declared {
			if !additionalAllowed {
				return fmt.Errorf("argument %s.%s is not declared", path, name)
			}
			continue
		}
		propertySchema, ok := rawSchema.(map[string]any)
		if !ok {
			continue
		}
		if err := validateSchemaValue(path+"."+name, propertySchema, object[name]); err != nil {
			return err
		}
	}
	return nil
}

// validateNumberBounds checks the numeric range keywords.
func validateNumberBounds(path string, schema map[string]any, value float64) error {
	if minimum, ok := floatKeyword(schema, "minimum"); ok && value < minimum {
		return fmt.Errorf("argument %s must be at least %v", path, minimum)
	}
	if maximum, ok := floatKeyword(schema, "maximum"); ok && value > maximum {
		return fmt.Errorf("argument %s must be at most %v", path, maximum)
	}
	return nil
}

// intKeyword reads an integer schema keyword.
func intKeyword(schema map[string]any, name string) (int, bool) {
	value, ok := numberKeyword(schema[name])
	if !ok {
		return 0, false
	}
	return int(value), true
}

// floatKeyword reads a numeric schema keyword.
func floatKeyword(schema map[string]any, name string) (float64, bool) {
	return numberKeyword(schema[name])
}

// numberKeyword converts a decoded JSON number or a schema literal into float64.
func numberKeyword(value any) (float64, bool) {
	switch number := value.(type) {
	case float64:
		return number, true
	case float32:
		return float64(number), true
	case int:
		return float64(number), true
	case int64:
		return float64(number), true
	case json.Number:
		parsed, err := number.Float64()
		return parsed, err == nil
	default:
		return 0, false
	}
}

// enumStrings converts a generated vocabulary into a JSON-Schema enum list.
//
// It lives here rather than in tools.go so every schema builder and the validator share one
// canonical conversion. The generic constraint keeps a caller from passing an untyped list.
func enumStrings[T ~string](values []T) []string {
	texts := make([]string, 0, len(values))
	for _, value := range values {
		texts = append(texts, string(value))
	}
	return texts
}

// stringListArgument reads an optional array-of-strings argument.
func stringListArgument(name string, arguments map[string]any) ([]string, error) {
	raw, ok := arguments[name]
	if !ok || raw == nil {
		return nil, nil
	}
	values, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("%s must be an array of strings", name)
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		text, err := stringValue(name, value)
		if err != nil {
			return nil, err
		}
		out = append(out, strings.TrimSpace(text))
	}
	return out, nil
}

// optionalStringArgument reads an optional string argument.
func optionalStringArgument(name string, arguments map[string]any) (string, bool, error) {
	raw, ok := arguments[name]
	if !ok || raw == nil {
		return "", false, nil
	}
	text, err := stringValue(name, raw)
	if err != nil {
		return "", false, err
	}
	return text, true, nil
}

// optionalBoolArgument reads an optional boolean argument.
func optionalBoolArgument(name string, arguments map[string]any) (bool, bool, error) {
	raw, ok := arguments[name]
	if !ok || raw == nil {
		return false, false, nil
	}
	value, ok := raw.(bool)
	if !ok {
		return false, false, fmt.Errorf("%s must be a boolean", name)
	}
	return value, true, nil
}

// optionalIntArgument reads an optional integer argument.
func optionalIntArgument(name string, arguments map[string]any) (int, bool, error) {
	raw, ok := arguments[name]
	if !ok || raw == nil {
		return 0, false, nil
	}
	value, err := numberValue(name, raw)
	if err != nil {
		return 0, false, err
	}
	return value, true, nil
}
