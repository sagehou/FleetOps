package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Contract bounds repeated here because the server is the last line of defence: an adapter
// must not be the only place a client value is checked.
const (
	maxNameLength       = 128
	maxCategories       = 32
	minSamplingNormal   = 10
	maxSamplingNormal   = 3600
	minSamplingAnomaly  = 5
	maxSamplingAnomaly  = 900
	minSamplingSevere   = 5
	maxSamplingSevere   = 300
	minUploadNormal     = 60
	maxUploadNormal     = 86400
	minUploadAnomaly    = 60
	maxUploadAnomaly    = 3600
	minUploadSevere     = 60
	maxUploadSevere     = 900
	minAnomalyWindow    = 30
	maxAnomalyWindow    = 100000
	minMADWarning       = 0.5
	maxMADWarning       = 20.0
	minMADCritical      = 0.5
	maxMADCritical      = 50.0
	minConfirmSamples   = 1
	maxConfirmSamples   = 60
	minIdempotencyKey   = 8
	maxIdempotencyKey   = 128
	maxChangeSummaryLen = 512
)

// idempotencyPattern matches the frozen Idempotency-Key contract.
var idempotencyPattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]+$`)

// uuidPattern matches the canonical lowercase UUID the contract declares for identifiers.
var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// collectionContent is validated policy content before server-assigned identity is attached.
type collectionContent struct {
	Name       string
	Scope      domain.CollectionPolicyScope
	ScopeID    *string
	Categories []domain.MetricCategory
	Sampling   domain.SamplingPolicy
	Upload     domain.UploadPolicy
	Anomaly    domain.AnomalyPolicy
}

// validateInput checks every contract bound before any lookup or write happens.
//
// Validation is total and explicit: a value is never clamped. Silent clamping would leave the
// server and the Agent disagreeing about the cadence actually in force, which is the one thing
// the policy revision model exists to prevent.
func validateInput(input app.CollectionPolicyInput) (collectionContent, error) {
	name := strings.TrimSpace(input.Name)
	if name == "" {
		return collectionContent{}, fmt.Errorf("%w: name is required", ErrInvalidPolicy)
	}
	if utf8.RuneCountInString(name) > maxNameLength {
		return collectionContent{}, fmt.Errorf("%w: name exceeds %d characters", ErrInvalidPolicy, maxNameLength)
	}
	if !isKnownScope(input.Scope) {
		return collectionContent{}, fmt.Errorf("%w: undeclared scope %q", ErrInvalidPolicy, input.Scope)
	}
	scopeID, err := validateScopeID(input.Scope, input.ScopeID)
	if err != nil {
		return collectionContent{}, err
	}
	categories, err := validateCategories(input.Categories)
	if err != nil {
		return collectionContent{}, err
	}
	if err := validateSampling(input.Sampling); err != nil {
		return collectionContent{}, err
	}
	if err := validateUpload(input.Upload); err != nil {
		return collectionContent{}, err
	}
	anomaly := domain.DefaultAnomalyPolicy()
	if input.AnomalyDetection != nil {
		anomaly = *input.AnomalyDetection
	}
	if err := validateAnomaly(anomaly); err != nil {
		return collectionContent{}, err
	}
	return collectionContent{
		Name:       name,
		Scope:      input.Scope,
		ScopeID:    scopeID,
		Categories: categories,
		Sampling:   input.Sampling,
		Upload:     input.Upload,
		Anomaly:    anomaly,
	}, nil
}

// validateScopeID enforces the contract's global/non-global split and the UUID shape.
func validateScopeID(scope domain.CollectionPolicyScope, scopeID *string) (*string, error) {
	if scope == contract.CollectionPolicyScopeGlobal {
		if scopeID != nil && strings.TrimSpace(*scopeID) != "" {
			return nil, fmt.Errorf("%w: a global policy must not carry a scope id", ErrInvalidPolicy)
		}
		return nil, nil
	}
	if scopeID == nil || strings.TrimSpace(*scopeID) == "" {
		return nil, fmt.Errorf("%w: %s policy requires a scope id", ErrInvalidPolicy, scope)
	}
	trimmed := strings.TrimSpace(*scopeID)
	if !uuidPattern.MatchString(trimmed) {
		return nil, fmt.Errorf("%w: scope id %q is not a lowercase UUID", ErrInvalidPolicy, trimmed)
	}
	return &trimmed, nil
}

// validateCategories enforces the contract's category rules, including "basic is always on".
func validateCategories(categories []domain.MetricCategory) ([]domain.MetricCategory, error) {
	if len(categories) == 0 {
		return nil, fmt.Errorf("%w: at least one metric category is required", ErrInvalidPolicy)
	}
	if len(categories) > maxCategories {
		return nil, fmt.Errorf("%w: %d categories exceed the limit of %d", ErrInvalidPolicy, len(categories), maxCategories)
	}
	seen := make(map[domain.MetricCategory]struct{}, len(categories))
	out := make([]domain.MetricCategory, 0, len(categories))
	for _, category := range categories {
		if _, err := contract.ParseMetricCategory(string(category)); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidPolicy, err)
		}
		if _, duplicate := seen[category]; duplicate {
			return nil, fmt.Errorf("%w: duplicate category %q", ErrInvalidPolicy, category)
		}
		seen[category] = struct{}{}
		out = append(out, category)
	}
	if _, basic := seen[contract.MetricCategoryBasic]; !basic {
		return nil, fmt.Errorf("%w: the basic category is always required", ErrInvalidPolicy)
	}
	return out, nil
}

// validateSampling checks the contract ranges and the tier ordering.
func validateSampling(sampling domain.SamplingPolicy) error {
	if err := checkRange("sampling.normal_seconds", int64(sampling.NormalSeconds), minSamplingNormal, maxSamplingNormal); err != nil {
		return err
	}
	if err := checkRange("sampling.anomaly_seconds", int64(sampling.AnomalySeconds), minSamplingAnomaly, maxSamplingAnomaly); err != nil {
		return err
	}
	if err := checkRange("sampling.severe_anomaly_seconds", int64(sampling.SevereAnomalySeconds), minSamplingSevere, maxSamplingSevere); err != nil {
		return err
	}
	if sampling.AnomalySeconds > sampling.NormalSeconds {
		return fmt.Errorf("%w: anomaly sampling must not be slower than normal sampling", ErrInvalidPolicy)
	}
	if sampling.SevereAnomalySeconds > sampling.AnomalySeconds {
		return fmt.Errorf("%w: severe sampling must not be slower than anomaly sampling", ErrInvalidPolicy)
	}
	return nil
}

// validateUpload checks the contract ranges and the upload ordering.
func validateUpload(upload domain.UploadPolicy) error {
	if err := checkRange("upload.normal_seconds", int64(upload.NormalSeconds), minUploadNormal, maxUploadNormal); err != nil {
		return err
	}
	if err := checkRange("upload.anomaly_seconds", int64(upload.AnomalySeconds), minUploadAnomaly, maxUploadAnomaly); err != nil {
		return err
	}
	if err := checkRange("upload.severe_anomaly_initial_seconds", int64(upload.SevereAnomalyInitialSeconds), minUploadSevere, maxUploadSevere); err != nil {
		return err
	}
	if upload.AnomalySeconds > upload.NormalSeconds {
		return fmt.Errorf("%w: anomaly upload must not be slower than normal upload", ErrInvalidPolicy)
	}
	if upload.SevereAnomalyInitialSeconds > upload.AnomalySeconds {
		return fmt.Errorf("%w: severe upload must not be slower than anomaly upload", ErrInvalidPolicy)
	}
	return nil
}

// validateAnomaly checks the baseline detector's declared bounds.
func validateAnomaly(anomaly domain.AnomalyPolicy) error {
	if err := checkRange("anomaly_detection.window_samples", int64(anomaly.WindowSamples), minAnomalyWindow, maxAnomalyWindow); err != nil {
		return err
	}
	if err := checkFloatRange("anomaly_detection.mad_multiplier_warning", anomaly.MADMultiplierWarning, minMADWarning, maxMADWarning); err != nil {
		return err
	}
	if err := checkFloatRange("anomaly_detection.mad_multiplier_critical", anomaly.MADMultiplierCritical, minMADCritical, maxMADCritical); err != nil {
		return err
	}
	if anomaly.MADMultiplierCritical <= anomaly.MADMultiplierWarning {
		return fmt.Errorf("%w: the critical MAD multiplier must exceed the warning multiplier", ErrInvalidPolicy)
	}
	if err := checkRange("anomaly_detection.consecutive_confirmation_samples",
		int64(anomaly.ConsecutiveConfirmationSamples), minConfirmSamples, maxConfirmSamples); err != nil {
		return err
	}
	if anomaly.RecoveryThresholdRatio < 0 || anomaly.RecoveryThresholdRatio > 1 {
		return fmt.Errorf("%w: recovery_threshold_ratio %.3f is outside [0, 1]", ErrInvalidPolicy, anomaly.RecoveryThresholdRatio)
	}
	return nil
}

// checkRange rejects an integer outside its declared range.
func checkRange(field string, value, low, high int64) error {
	if value < low || value > high {
		return fmt.Errorf("%w: %s %d is outside [%d, %d]", ErrInvalidPolicy, field, value, low, high)
	}
	return nil
}

// checkFloatRange rejects a numeric value outside its declared range.
func checkFloatRange(field string, value, low, high float64) error {
	if value < low || value > high {
		return fmt.Errorf("%w: %s %g is outside [%g, %g]", ErrInvalidPolicy, field, value, low, high)
	}
	return nil
}

// validateIdempotencyKey enforces the required create header's shape.
func validateIdempotencyKey(key string) error {
	if len(key) < minIdempotencyKey || len(key) > maxIdempotencyKey {
		return fmt.Errorf("%w: idempotency key length %d is outside [%d, %d]",
			ErrInvalidPolicy, len(key), minIdempotencyKey, maxIdempotencyKey)
	}
	if !idempotencyPattern.MatchString(key) {
		return fmt.Errorf("%w: idempotency key contains an undeclared character", ErrInvalidPolicy)
	}
	return nil
}

// isKnownScope reports whether the scope is one of the three declared tiers.
func isKnownScope(scope domain.CollectionPolicyScope) bool {
	for _, candidate := range contract.CollectionPolicyScopeValues {
		if candidate == scope {
			return true
		}
	}
	return false
}

// policyRequestHash is the stable digest stored beside an Idempotency-Key.
//
// It covers every client-controlled field and the caller. A replay with the same body returns
// the stored response; the same key with a different body is a documented conflict.
func policyRequestHash(actor app.Actor, content collectionContent) (string, error) {
	categories := make([]string, 0, len(content.Categories))
	for _, category := range content.Categories {
		categories = append(categories, string(category))
	}
	payload := struct {
		Actor      string   `json:"actor"`
		Name       string   `json:"name"`
		Scope      string   `json:"scope"`
		ScopeID    string   `json:"scope_id,omitempty"`
		Categories []string `json:"categories"`
		Sampling   struct {
			Normal  int64 `json:"normal"`
			Anomaly int64 `json:"anomaly"`
			Severe  int64 `json:"severe"`
		} `json:"sampling"`
		Upload struct {
			Normal    int64 `json:"normal"`
			Anomaly   int64 `json:"anomaly"`
			Severe    int64 `json:"severe"`
			Immediate bool  `json:"immediate"`
		} `json:"upload"`
		Anomaly domain.AnomalyPolicy `json:"anomaly"`
	}{
		Actor:      actor.Principal.ID,
		Name:       content.Name,
		Scope:      string(content.Scope),
		Categories: categories,
		Anomaly:    content.Anomaly,
	}
	if content.ScopeID != nil {
		payload.ScopeID = *content.ScopeID
	}
	payload.Sampling.Normal = int64(content.Sampling.NormalSeconds)
	payload.Sampling.Anomaly = int64(content.Sampling.AnomalySeconds)
	payload.Sampling.Severe = int64(content.Sampling.SevereAnomalySeconds)
	payload.Upload.Normal = int64(content.Upload.NormalSeconds)
	payload.Upload.Anomaly = int64(content.Upload.AnomalySeconds)
	payload.Upload.Severe = int64(content.Upload.SevereAnomalyInitialSeconds)
	payload.Upload.Immediate = content.Upload.CriticalEventsImmediate
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode idempotency payload: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

// changeSummaryForCreate is the stable summary key of a first revision.
func changeSummaryForCreate() string { return "created" }

// changeSummaryForRevise names the fields that differ from the current revision.
//
// It is a machine key, never localized prose: audit and evidence readers compare keys, and a
// translated sentence would make the same change unrecognizable across locales.
func changeSummaryForRevise(current domain.CollectionPolicy, next collectionContent) (string, error) {
	changed := make([]string, 0, 8)
	if current.Name != next.Name {
		changed = append(changed, "name")
	}
	if current.Scope != next.Scope {
		changed = append(changed, "scope")
	}
	if !sameOptionalString(current.ScopeID, next.ScopeID) {
		changed = append(changed, "scope_id")
	}
	if !sameCategories(current.Categories, next.Categories) {
		changed = append(changed, "categories")
	}
	if current.Sampling != next.Sampling {
		changed = append(changed, "sampling")
	}
	if current.Upload != next.Upload {
		changed = append(changed, "upload")
	}
	if current.Anomaly != next.Anomaly {
		changed = append(changed, "anomaly_detection")
	}
	if len(changed) == 0 {
		return "revised:no_content_change", nil
	}
	sort.Strings(changed)
	summary := "revised:" + strings.Join(changed, ",")
	if len(summary) > maxChangeSummaryLen {
		return "", fmt.Errorf("change summary exceeds %d bytes", maxChangeSummaryLen)
	}
	return summary, nil
}

// sameOptionalString compares two optional identifiers.
func sameOptionalString(left, right *string) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}

// sameCategories compares two category lists in order.
func sameCategories(left, right []domain.MetricCategory) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

// mapPolicyError translates persistence outcomes into the policy service vocabulary.
func mapPolicyError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, persistence.ErrNotFound):
		return ErrNotFound
	case errors.Is(err, persistence.ErrPolicyScopeTaken):
		return fmt.Errorf("%w: this scope already has a collection policy", ErrConflict)
	case errors.Is(err, persistence.ErrPolicyRevisionStale):
		return fmt.Errorf("%w: the policy was revised concurrently; reload and retry", ErrConflict)
	case errors.Is(err, persistence.ErrIdempotencyConflict):
		return fmt.Errorf("%w: the Idempotency-Key was reused with a different request", ErrIdempotencyConflict)
	case errors.Is(err, persistence.ErrInvalidRecord), errors.Is(err, persistence.ErrConflict):
		return fmt.Errorf("%w: %w", ErrInvalidPolicy, err)
	default:
		return err
	}
}
