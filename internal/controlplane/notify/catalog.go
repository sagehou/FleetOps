package notify

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// This file owns the notification text.
//
// Issue #57 owns the locale contract (which tags exist, how a preference resolves, and that the
// fallback is en-US); this package owns the notification wording, the same way the CLI owns its
// terminal wording. The notification catalog is validated against domain.SupportedLocales at
// startup, so a new language is a catalog addition rather than a change to routing or delivery.
//
// Only fixed, reviewed templates and allow-listed machine identifiers reach a push message. Event
// payloads, hostnames, log lines and response bodies are never interpolated, which is what keeps
// credentials and sensitive diagnostic data out of the notifier.

// messageID is a stable catalog key. Text is never the key, so re-wording a message cannot change
// a call site and a missing translation is a startup error rather than a half-English push.
type messageID string

// Notification catalog keys.
const (
	msgTitleAlert      messageID = "notify.title.alert"
	msgTitleRecovery   messageID = "notify.title.recovery"
	msgLineSeverity    messageID = "notify.line.severity"
	msgLineNode        messageID = "notify.line.node"
	msgLineOccurred    messageID = "notify.line.occurred"
	msgSeverityInfo    messageID = "notify.severity.info"
	msgSeverityWarning messageID = "notify.severity.warning"
	msgSeverityError   messageID = "notify.severity.error"
	msgSeverityCrit    messageID = "notify.severity.critical"

	msgEventNodeEnrolled        messageID = "notify.event.node_enrolled"
	msgEventNodeDisabled        messageID = "notify.event.node_disabled"
	msgEventNodeRetired         messageID = "notify.event.node_retired"
	msgEventNodeUnreachable     messageID = "notify.event.node_unreachable"
	msgEventNodeRecovered       messageID = "notify.event.node_recovered"
	msgEventAgentRevoked        messageID = "notify.event.agent_revoked"
	msgEventAgentSuspended      messageID = "notify.event.agent_suspended"
	msgEventAgentRotationDue    messageID = "notify.event.agent_rotation_due"
	msgEventAnomalyDetected     messageID = "notify.event.anomaly_detected"
	msgEventAnomalyRecovered    messageID = "notify.event.anomaly_recovered"
	msgEventDriftDetected       messageID = "notify.event.drift_detected"
	msgEventDriftCleared        messageID = "notify.event.drift_cleared"
	msgEventWatchtowerFailed    messageID = "notify.event.watchtower_update_failed"
	msgEventWatchtowerRecovered messageID = "notify.event.watchtower_update_recovered"
	msgEventWatchtowerInactive  messageID = "notify.event.watchtower_inactive"
	msgEventWatchtowerResumed   messageID = "notify.event.watchtower_activity_resumed"
	msgEventWatchtowerExited    messageID = "notify.event.watchtower_instance_exited"
	msgEventWatchtowerStarted   messageID = "notify.event.watchtower_instance_recovered"
	msgEventTaskFailed          messageID = "notify.event.task_failed"
	msgEventTaskUnknown         messageID = "notify.event.task_unknown"
	msgEventApprovalExpired     messageID = "notify.event.approval_expired"
	msgEventApprovalRejected    messageID = "notify.event.approval_rejected"
	msgEventExportFailed        messageID = "notify.event.export_failed"
	msgEventBackupFailed        messageID = "notify.event.backup_failed"

	// Legal Hold review reminder. It is instance-scoped (an Export ID has no node), so it uses
	// the #15 renderer and sender directly rather than the node episode queue.
	msgTitleLegalHoldReview messageID = "notify.legal_hold.review_title"
	msgBodyLegalHoldReview  messageID = "notify.legal_hold.review_body"

	// MCP export preauthorization expiry reminder. It is instance-scoped (an Agent grant has no
	// node), so it also uses the #15 renderer and sender directly.
	msgTitleExportPreauthExpiry messageID = "notify.export_preauthorization.expiry_title"
	msgBodyExportPreauthExpiry  messageID = "notify.export_preauthorization.expiry_body"
)

// eventLabelMessages maps each routed contract event type onto its catalog label.
//
// The map is explicit rather than built from a dotted key at run time: a dynamic key would make a
// missing translation undetectable by static validation, which is exactly the failure mode Issue
// #57 forbids.
var eventLabelMessages = map[contract.EventType]messageID{
	contract.EventTypeNodeEnrolled:                msgEventNodeEnrolled,
	contract.EventTypeNodeDisabled:                msgEventNodeDisabled,
	contract.EventTypeNodeRetired:                 msgEventNodeRetired,
	contract.EventTypeNodeUnreachable:             msgEventNodeUnreachable,
	contract.EventTypeNodeRecovered:               msgEventNodeRecovered,
	contract.EventTypeAgentRevoked:                msgEventAgentRevoked,
	contract.EventTypeAgentSuspended:              msgEventAgentSuspended,
	contract.EventTypeAgentRotationDue:            msgEventAgentRotationDue,
	contract.EventTypeMetricAnomalyDetected:       msgEventAnomalyDetected,
	contract.EventTypeMetricAnomalyRecovered:      msgEventAnomalyRecovered,
	contract.EventTypeConfigDriftDetected:         msgEventDriftDetected,
	contract.EventTypeConfigDriftCleared:          msgEventDriftCleared,
	contract.EventTypeWatchtowerUpdateFailed:      msgEventWatchtowerFailed,
	contract.EventTypeWatchtowerUpdateRecovered:   msgEventWatchtowerRecovered,
	contract.EventTypeWatchtowerInactive:          msgEventWatchtowerInactive,
	contract.EventTypeWatchtowerActivityResumed:   msgEventWatchtowerResumed,
	contract.EventTypeWatchtowerInstanceExited:    msgEventWatchtowerExited,
	contract.EventTypeWatchtowerInstanceRecovered: msgEventWatchtowerStarted,
	contract.EventTypeTaskFailed:                  msgEventTaskFailed,
	contract.EventTypeTaskUnknown:                 msgEventTaskUnknown,
	contract.EventTypeApprovalExpired:             msgEventApprovalExpired,
	contract.EventTypeApprovalRejected:            msgEventApprovalRejected,
	contract.EventTypeExportFailed:                msgEventExportFailed,
	contract.EventTypeBackupFailed:                msgEventBackupFailed,
}

// severityMessages maps the declared severities onto their catalog labels.
var severityMessages = map[contract.Severity]messageID{
	contract.SeverityInfo:     msgSeverityInfo,
	contract.SeverityWarning:  msgSeverityWarning,
	contract.SeverityError:    msgSeverityError,
	contract.SeverityCritical: msgSeverityCrit,
}

// catalog is one locale's notification messages.
type catalog struct {
	locale   string
	messages map[messageID]string
}

// text returns the message for id with placeholders substituted.
//
// A missing key renders as its ID. Catalogs are validated at startup, so this is a defensive
// fallback that keeps a push deliverable instead of sending an empty title.
func (c *catalog) text(id messageID, params map[string]string) string {
	template, ok := c.messages[id]
	if !ok {
		return string(id)
	}
	return interpolate(template, params)
}

// catalogs holds the shipped notification catalogs.
var catalogs = map[string]*catalog{
	domain.FallbackLocale: {
		locale: domain.FallbackLocale,
		messages: map[messageID]string{
			msgTitleAlert:      "FleetOps alert: {event}",
			msgTitleRecovery:   "FleetOps recovery: {event}",
			msgLineSeverity:    "Severity: {severity}",
			msgLineNode:        "Node: {node}",
			msgLineOccurred:    "Occurred (UTC): {time}",
			msgSeverityInfo:    "Info",
			msgSeverityWarning: "Warning",
			msgSeverityError:   "Error",
			msgSeverityCrit:    "Critical",

			msgEventNodeEnrolled:        "Node enrolled",
			msgEventNodeDisabled:        "Node disabled",
			msgEventNodeRetired:         "Node retired",
			msgEventNodeUnreachable:     "Node unreachable",
			msgEventNodeRecovered:       "Node recovered",
			msgEventAgentRevoked:        "Agent identity revoked",
			msgEventAgentSuspended:      "Agent identity suspended",
			msgEventAgentRotationDue:    "Agent key rotation due",
			msgEventAnomalyDetected:     "Threshold crossed",
			msgEventAnomalyRecovered:    "Threshold recovered",
			msgEventDriftDetected:       "Configuration drift detected",
			msgEventDriftCleared:        "Configuration drift cleared",
			msgEventWatchtowerFailed:    "Watchtower update failed",
			msgEventWatchtowerRecovered: "Watchtower update recovered",
			msgEventWatchtowerInactive:  "Watchtower has not scanned recently",
			msgEventWatchtowerResumed:   "Watchtower activity resumed",
			msgEventWatchtowerExited:    "Watchtower container stopped",
			msgEventWatchtowerStarted:   "Watchtower container recovered",
			msgEventTaskFailed:          "Task failed",
			msgEventTaskUnknown:         "Task result unknown",
			msgEventApprovalExpired:     "Approval expired",
			msgEventApprovalRejected:    "Approval rejected",
			msgEventExportFailed:        "Evidence export failed",
			msgEventBackupFailed:        "Backup failed",

			msgTitleLegalHoldReview: "FleetOps Legal Hold review due",
			msgBodyLegalHoldReview:  "Export {export} is under Legal Hold and its review is due at {due}. Responsible holder: {holder}. The review does not release the hold automatically.",

			msgTitleExportPreauthExpiry: "FleetOps MCP export preauthorization expiring soon",
			msgBodyExportPreauthExpiry:  "MCP export preauthorization {preauthorization} for Agent {agent} (owning user {owner}) expires at {due}. New exports and downloads are refused after expiry; renew or revoke it before then.",
		},
	},
	"zh-CN": {
		locale: "zh-CN",
		messages: map[messageID]string{
			msgTitleAlert:      "FleetOps 告警：{event}",
			msgTitleRecovery:   "FleetOps 恢复：{event}",
			msgLineSeverity:    "严重级别：{severity}",
			msgLineNode:        "节点：{node}",
			msgLineOccurred:    "发生时间（UTC）：{time}",
			msgSeverityInfo:    "信息",
			msgSeverityWarning: "警告",
			msgSeverityError:   "错误",
			msgSeverityCrit:    "严重",

			msgEventNodeEnrolled:        "节点已纳管",
			msgEventNodeDisabled:        "节点已停用",
			msgEventNodeRetired:         "节点已退役",
			msgEventNodeUnreachable:     "节点离线",
			msgEventNodeRecovered:       "节点已恢复",
			msgEventAgentRevoked:        "Agent 身份已撤销",
			msgEventAgentSuspended:      "Agent 身份已暂停",
			msgEventAgentRotationDue:    "Agent 密钥需要轮换",
			msgEventAnomalyDetected:     "阈值越界",
			msgEventAnomalyRecovered:    "阈值已恢复",
			msgEventDriftDetected:       "配置漂移已检测",
			msgEventDriftCleared:        "配置漂移已清除",
			msgEventWatchtowerFailed:    "Watchtower 更新失败",
			msgEventWatchtowerRecovered: "Watchtower 更新已恢复",
			msgEventWatchtowerInactive:  "Watchtower 长时间未扫描",
			msgEventWatchtowerResumed:   "Watchtower 已恢复活动",
			msgEventWatchtowerExited:    "Watchtower 容器已停止",
			msgEventWatchtowerStarted:   "Watchtower 容器已恢复",
			msgEventTaskFailed:          "任务失败",
			msgEventTaskUnknown:         "任务结果未知",
			msgEventApprovalExpired:     "审批已过期",
			msgEventApprovalRejected:    "审批已拒绝",
			msgEventExportFailed:        "证据导出失败",
			msgEventBackupFailed:        "备份失败",

			msgTitleLegalHoldReview: "FleetOps 法律保全需要复核",
			msgBodyLegalHoldReview:  "导出 {export} 处于法律保全状态，复核时间 {due}。责任保全人：{holder}。复核本身不会自动解除保全。",

			msgTitleExportPreauthExpiry: "FleetOps MCP 导出预授权即将到期",
			msgBodyExportPreauthExpiry:  "Agent {agent}（属主 {owner}）的 MCP 导出预授权 {preauthorization} 将于 {due} 到期。到期后新的导出和下载会被拒绝，请在此之前续期或撤销。",
		},
	},
}

// RenderModel is the reviewed subset of an event that may appear in a push message.
//
// There is deliberately no payload, task description, command output, hostname or resource
// identifier field: a notification must not become a channel for sensitive or untrusted data.
// The resource id is still stored on the queue row and participates in the deduplication key, so
// an authorized operator can see which resource an episode belongs to without the push message
// interpolating Agent-supplied text.
type RenderModel struct {
	Kind       domain.NotificationKind
	EventType  domain.EventType
	Severity   domain.Severity
	NodeID     domain.NodeID
	OccurredAt domain.Timestamp
	Locale     string
}

// Render returns the localized title and body for one notification.
//
// The timestamp stays ISO-8601 UTC in every locale: it is machine-neutral, unambiguous, and a
// notification has no per-recipient time-zone preference to apply. Localizing the labels while
// keeping the instant canonical is what Issue #57 requires for machine values.
func Render(model RenderModel) (title string, message string) {
	selected := catalogFor(model.Locale)
	eventLabel := labelForEvent(selected, model.EventType)
	severityLabel := labelForSeverity(selected, model.Severity)

	titleID := msgTitleAlert
	if model.Kind == domain.NotificationKindRecovery {
		titleID = msgTitleRecovery
	}
	title = selected.text(titleID, map[string]string{"event": eventLabel})

	lines := []string{
		selected.text(msgLineSeverity, map[string]string{"severity": severityLabel}),
		selected.text(msgLineNode, map[string]string{"node": sanitizeIdentifier(model.NodeID)}),
	}
	lines = append(lines, selected.text(msgLineOccurred, map[string]string{
		"time": model.OccurredAt.UTC().Format(time.RFC3339),
	}))
	message = strings.Join(lines, "\n")

	return truncateUTF8(title, domain.MaxNotificationTitleLength),
		truncateUTF8(message, domain.MaxNotificationMessageLength)
}

// catalogFor returns the catalog for a tag, falling back to the domain fallback.
func catalogFor(locale string) *catalog {
	if selected, ok := catalogs[locale]; ok {
		return selected
	}
	return catalogs[domain.FallbackLocale]
}

// labelForEvent localizes an event type, falling back to the stable machine value.
//
// The fallback is safe because event type names are machine identifiers, not user data. It also
// means a future contract type can never make the pipeline crash before its label is added.
func labelForEvent(selected *catalog, eventType domain.EventType) string {
	if id, ok := eventLabelMessages[eventType]; ok {
		if text, ok := selected.messages[id]; ok {
			return text
		}
	}
	return string(eventType)
}

// labelForSeverity localizes a severity, falling back to the stable machine value.
func labelForSeverity(selected *catalog, severity domain.Severity) string {
	if id, ok := severityMessages[severity]; ok {
		if text, ok := selected.messages[id]; ok {
			return text
		}
	}
	return string(severity)
}

// validateCatalogs proves every locale is complete before the service accepts work.
//
// It checks three things a missing-translation bug would otherwise hide until a push was already
// in flight: every catalog matches the domain's supported set, every key exists everywhere, and
// every routed event and severity has a label.
func validateCatalogs() error {
	if len(catalogs) != len(domain.SupportedLocales) {
		return fmt.Errorf("notification catalogs %d do not match %d supported locales",
			len(catalogs), len(domain.SupportedLocales))
	}
	fallback, ok := catalogs[domain.FallbackLocale]
	if !ok {
		return fmt.Errorf("notification fallback catalog %q is missing", domain.FallbackLocale)
	}
	for _, tag := range domain.SupportedLocales {
		selected, ok := catalogs[tag]
		if !ok {
			return fmt.Errorf("supported locale %q has no notification catalog", tag)
		}
		for id := range fallback.messages {
			if _, ok := selected.messages[id]; !ok {
				return fmt.Errorf("notification catalog %q is missing message %q", tag, id)
			}
		}
		for id := range selected.messages {
			if _, ok := fallback.messages[id]; !ok {
				return fmt.Errorf("notification catalog %q defines unknown message %q", tag, id)
			}
		}
	}
	for eventType, id := range eventLabelMessages {
		for locale, selected := range catalogs {
			if _, ok := selected.messages[id]; !ok {
				return fmt.Errorf("event %q has no label in notification catalog %q", eventType, locale)
			}
		}
	}
	for severity, id := range severityMessages {
		for locale, selected := range catalogs {
			if _, ok := selected.messages[id]; !ok {
				return fmt.Errorf("severity %q has no label in notification catalog %q", severity, locale)
			}
		}
	}
	for _, key := range []messageID{
		msgTitleAlert, msgTitleRecovery, msgLineSeverity, msgLineNode, msgLineOccurred,
	} {
		for locale, selected := range catalogs {
			if _, ok := selected.messages[key]; !ok {
				return fmt.Errorf("notification catalog %q is missing message %q", locale, key)
			}
		}
	}
	return nil
}

// interpolate substitutes `{name}` placeholders.
//
// An unknown placeholder is left visible, matching the shared i18n renderer: it is the clearest
// signal that a call site and a catalog disagree, and it never makes the message fail to send.
func interpolate(template string, params map[string]string) string {
	var builder strings.Builder
	builder.Grow(len(template))
	for index := 0; index < len(template); {
		open := strings.IndexByte(template[index:], '{')
		if open < 0 {
			builder.WriteString(template[index:])
			break
		}
		open += index
		builder.WriteString(template[index:open])
		closing := strings.IndexByte(template[open:], '}')
		if closing < 0 {
			builder.WriteString(template[open:])
			break
		}
		closing += open
		name := template[open+1 : closing]
		if value, ok := params[name]; ok {
			builder.WriteString(value)
		} else {
			builder.WriteString(template[open : closing+1])
		}
		index = closing + 1
	}
	return builder.String()
}

// sanitizeIdentifier keeps a machine identifier safe for a single message line.
//
// It strips newlines and control characters, replaces anything outside a conservative identifier
// set, and bounds the length. Resource identifiers are Agent-supplied, so this is the boundary
// where untrusted text stops being able to forge message structure.
func sanitizeIdentifier(value string) string {
	trimmed := strings.TrimSpace(value)
	var builder strings.Builder
	builder.Grow(len(trimmed))
	for _, char := range trimmed {
		switch {
		case char >= 'a' && char <= 'z',
			char >= 'A' && char <= 'Z',
			char >= '0' && char <= '9',
			char == '-', char == '_', char == '.', char == ':', char == '/', char == '@':
			builder.WriteRune(char)
		default:
			builder.WriteByte('?')
		}
	}
	sanitized := builder.String()
	const maxIdentifierLength = 128
	if len(sanitized) > maxIdentifierLength {
		sanitized = sanitized[:maxIdentifierLength]
	}
	return sanitized
}

// truncateUTF8 bounds a string without splitting a multi-byte character.
func truncateUTF8(text string, maxBytes int) string {
	if len(text) <= maxBytes {
		return text
	}
	cut := text[:maxBytes]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut
}
