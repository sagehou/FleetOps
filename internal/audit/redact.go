package audit

import (
	"regexp"
	"sort"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Redaction is the proof that filtering ran before persistence.
//
// It carries field paths and stable rule identifiers, never a removed value. The service
// copies this into domain.RedactionRecord and the chain hashes both the sanitized detail and
// the proof, so a reader can see that filtering happened without seeing the secret.
type Redaction struct {
	Rules []contract.RedactionRule
	Paths []string
	Count int
}

var (
	privateKeyPattern = regexp.MustCompile("-----BEGIN " + "[A-Z0-9 ]*" + "PRIVATE KEY-----")
	bearerPattern     = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+`)
	basicPattern      = regexp.MustCompile(`(?i)\bbasic\s+[A-Za-z0-9+/=]+`)
	cookiePattern     = regexp.MustCompile(`(?i)\b(?:set-)?cookie\s*:[^\r\n]*`)
	authURLPattern    = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@`)
	secretQuery       = regexp.MustCompile(`(?i)(?:[?&;]|^)(password|passwd|token|api_key|apikey|secret|access_key)=([^&;\s]+)`)
)

// RedactDetail returns a sanitized copy of detail plus the applied rules and paths.
//
// The input map is never mutated: a caller may reuse it for a log line or an error and must
// not have its own secret disappear in place. Known credential key names are replaced even
// when the value is not a string, because a nested map under `private_key` is still a private
// key.
func RedactDetail(detail map[string]any) (map[string]any, Redaction) {
	proof := Redaction{
		Rules: []contract.RedactionRule{},
		Paths: []string{},
	}
	if detail == nil {
		return map[string]any{}, proof
	}
	sanitized := redactMap(detail, "detail", &proof)
	sort.Strings(proof.Paths)
	sort.Slice(proof.Rules, func(i, j int) bool { return proof.Rules[i] < proof.Rules[j] })
	return sanitized, proof
}

func redactMap(source map[string]any, prefix string, proof *Redaction) map[string]any {
	result := make(map[string]any, len(source))
	for key, value := range source {
		path := prefix + "." + key
		if rule := ruleForKey(key); rule != "" {
			result[key] = "[REDACTED]"
			recordRedaction(proof, path, rule)
			continue
		}
		result[key] = redactValue(value, path, proof)
	}
	return result
}

func redactValue(value any, path string, proof *Redaction) any {
	switch typed := value.(type) {
	case map[string]any:
		return redactMap(typed, path, proof)
	case map[string]string:
		converted := make(map[string]any, len(typed))
		for key, value := range typed {
			converted[key] = value
		}
		return redactMap(converted, path, proof)
	case []any:
		result := make([]any, len(typed))
		for index, item := range typed {
			result[index] = redactValue(item, path+"["+itoa(index)+"]", proof)
		}
		return result
	case []map[string]any:
		result := make([]map[string]any, len(typed))
		for index, item := range typed {
			result[index] = redactMap(item, path+"["+itoa(index)+"]", proof)
		}
		return result
	case []string:
		result := make([]string, len(typed))
		for index, item := range typed {
			result[index] = redactString(item, path+"["+itoa(index)+"]", proof)
		}
		return result
	case string:
		return redactString(typed, path, proof)
	default:
		return value
	}
}

func redactString(value, path string, proof *Redaction) string {
	// A private-key block replaces the whole field; other detectors may co-occur in one
	// free-form value, so every matching rule is applied instead of stopping at the first.
	if privateKeyPattern.MatchString(value) {
		recordRedaction(proof, path, contract.RedactionRulePrivateKeyBlock)
		return "[REDACTED]"
	}
	if bearerPattern.MatchString(value) {
		recordRedaction(proof, path, contract.RedactionRuleBearerToken)
		value = bearerPattern.ReplaceAllString(value, "Bearer [REDACTED]")
	}
	if basicPattern.MatchString(value) {
		recordRedaction(proof, path, contract.RedactionRuleBasicAuth)
		value = basicPattern.ReplaceAllString(value, "Basic [REDACTED]")
	}
	if cookiePattern.MatchString(value) {
		recordRedaction(proof, path, contract.RedactionRuleCookieHeader)
		value = cookiePattern.ReplaceAllString(value, "cookie: [REDACTED]")
	}
	if authURLPattern.MatchString(value) {
		recordRedaction(proof, path, contract.RedactionRuleConnectionString)
		value = authURLPattern.ReplaceAllString(value, "redacted://[REDACTED]@")
	}
	if secretQuery.MatchString(value) {
		recordRedaction(proof, path, contract.RedactionRuleSessionToken)
		value = secretQuery.ReplaceAllString(value, "$1=[REDACTED]")
	}
	return value
}

func ruleForKey(key string) contract.RedactionRule {
	lower := strings.ToLower(key)
	switch {
	case strings.Contains(lower, "private_key") || strings.Contains(lower, "privatekey"):
		return contract.RedactionRulePrivateKeyBlock
	case strings.Contains(lower, "cookie"):
		return contract.RedactionRuleCookieHeader
	case strings.Contains(lower, "authorization") || strings.Contains(lower, "bearer"):
		return contract.RedactionRuleBearerToken
	case strings.Contains(lower, "connection_string") || lower == "dsn":
		return contract.RedactionRuleConnectionString
	case strings.Contains(lower, "client_secret"):
		return contract.RedactionRuleSecretValueField
	case strings.Contains(lower, "api_key") || strings.Contains(lower, "apikey") ||
		strings.Contains(lower, "access_key"):
		return contract.RedactionRuleAPIKeyPattern
	case strings.Contains(lower, "session_token"):
		return contract.RedactionRuleSessionToken
	case strings.Contains(lower, "token"):
		return contract.RedactionRuleSessionToken
	case strings.Contains(lower, "secret"):
		return contract.RedactionRuleSecretValueField
	case strings.Contains(lower, "password") || strings.Contains(lower, "passwd"):
		return contract.RedactionRuleCredentialKeyName
	case strings.Contains(lower, "credential"):
		return contract.RedactionRuleCredentialKeyName
	case strings.Contains(lower, "env"):
		return contract.RedactionRuleEnvSecretValue
	default:
		return ""
	}
}

func recordRedaction(proof *Redaction, path string, rule contract.RedactionRule) {
	proof.Count++
	proof.Paths = append(proof.Paths, path)
	for _, existing := range proof.Rules {
		if existing == rule {
			return
		}
	}
	proof.Rules = append(proof.Rules, rule)
}

// itoa is a tiny integer formatter used only for field paths. Avoiding strconv keeps the
// package's import surface small and makes the path format independent of locale.
func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	negative := value < 0
	if negative {
		value = -value
	}
	var digits [20]byte
	index := len(digits)
	for value > 0 {
		index--
		digits[index] = byte('0' + value%10)
		value /= 10
	}
	if negative {
		index--
		digits[index] = '-'
	}
	return string(digits[index:])
}
