package i18n

import "fmt"

// MessageID identifies one human-readable message.
//
// It is a stable identifier, not the text: the same ID must resolve in every catalog, so a
// missing translation is a test failure rather than a half-English screen, and re-wording a
// message never changes call sites.
type MessageID string

// Human-readable messages the CLI surface ships in this release.
//
// Only text a person reads belongs here. Flag names, values, exit codes, JSON keys and log
// fields never do.
const (
	// MsgVersionHeader is the title line of the human-readable version report.
	MsgVersionHeader MessageID = "cli.version.header"
	// MsgFieldRow is the `label: value` template every report row uses.
	//
	// The separator is part of the catalog because it is punctuation, and punctuation is
	// language-specific: zh-CN uses the full-width colon. Values themselves are machine data and
	// are never translated.
	MsgFieldRow MessageID = "cli.field.row"
	// MsgLabelVersion labels the release version.
	MsgLabelVersion MessageID = "cli.version.version"
	// MsgLabelCommit labels the commit.
	MsgLabelCommit MessageID = "cli.version.commit"
	// MsgLabelBuildTime labels the build timestamp.
	MsgLabelBuildTime MessageID = "cli.version.buildTime"
	// MsgLabelGoVersion labels the Go toolchain version.
	MsgLabelGoVersion MessageID = "cli.version.goVersion"
	// MsgLabelPlatform labels the target platform.
	MsgLabelPlatform MessageID = "cli.version.platform"

	// CLI authentication recovery messages (Issue #8). They are prompt text only: each dynamic
	// value is an identifier, a count or a filesystem path, never a credential.
	MsgCLIAuthResetHeader   MessageID = "cli.auth.reset.header"
	MsgCLIAuthResetUser     MessageID = "cli.auth.reset.user"
	MsgCLIAuthResetPrompt   MessageID = "cli.auth.reset.prompt"
	MsgCLIAuthResetConfirm  MessageID = "cli.auth.reset.confirm"
	MsgCLIAuthResetMismatch MessageID = "cli.auth.reset.mismatch"
	MsgCLIAuthResetTTY      MessageID = "cli.auth.reset.tty"
	MsgCLIAuthResetDone     MessageID = "cli.auth.reset.done"
	MsgCLIAuthResetFailed   MessageID = "cli.auth.reset.failed"
	MsgCLIAuthSetupToken    MessageID = "cli.auth.setup.token"
)

// Catalog is one locale's human-readable messages.
type Catalog struct {
	locale   string
	messages map[MessageID]string
}

// Locale returns the catalog's BCP-47 tag.
func (c *Catalog) Locale() string { return c.locale }

// message returns the template for id.
func (c *Catalog) message(id MessageID) (string, bool) {
	text, ok := c.messages[id]
	return text, ok
}

// catalogs holds the shipped CLI catalogs, keyed by canonical tag.
//
// They share the Web catalogs' language set (the domain contract owns that set), but the
// messages are CLI-specific: a terminal has no buttons or empty states, and reusing a Web string
// in a terminal would couple the two surfaces' wording for no reason.
var catalogs = map[string]*Catalog{
	"en-US": {
		locale: "en-US",
		messages: map[MessageID]string{
			MsgVersionHeader:  "FleetOps build information",
			MsgFieldRow:       "{label}: {value}",
			MsgLabelVersion:   "Version",
			MsgLabelCommit:    "Commit",
			MsgLabelBuildTime: "Built",
			MsgLabelGoVersion: "Go",
			MsgLabelPlatform:  "Platform",

			MsgCLIAuthResetHeader:   "Reset a FleetOps account credential",
			MsgCLIAuthResetUser:     "Username",
			MsgCLIAuthResetPrompt:   "New credential: ",
			MsgCLIAuthResetConfirm:  "Repeat credential: ",
			MsgCLIAuthResetMismatch: "The credentials do not match.",
			MsgCLIAuthResetTTY:      "An interactive terminal is required.",
			MsgCLIAuthResetDone:     "Credential and MFA reset for {username}; {count} session(s) revoked.",
			MsgCLIAuthResetFailed:   "Reset failed: {detail}",
			MsgCLIAuthSetupToken:    "Wrote a new setup token to {path}.",
		},
	},
	"zh-CN": {
		locale: "zh-CN",
		messages: map[MessageID]string{
			MsgVersionHeader:  "FleetOps 构建信息",
			MsgFieldRow:       "{label}：{value}",
			MsgLabelVersion:   "版本",
			MsgLabelCommit:    "提交",
			MsgLabelBuildTime: "构建时间",
			MsgLabelGoVersion: "Go 版本",
			MsgLabelPlatform:  "平台",

			MsgCLIAuthResetHeader:   "重置 FleetOps 账户凭据",
			MsgCLIAuthResetUser:     "用户名",
			MsgCLIAuthResetPrompt:   "新凭据：",
			MsgCLIAuthResetConfirm:  "再次输入凭据：",
			MsgCLIAuthResetMismatch: "两次输入的凭据不一致。",
			MsgCLIAuthResetTTY:      "需要在交互式终端中运行。",
			MsgCLIAuthResetDone:     "已重置 {username} 的凭据与 MFA；撤销了 {count} 个会话。",
			MsgCLIAuthResetFailed:   "重置失败：{detail}",
			MsgCLIAuthSetupToken:    "已写入新的初始化令牌到 {path}。",
		},
	},
}

// fallbackCatalogLocale is the CLI fallback. Kept next to the catalogs so the map and the
// fallback cannot drift apart.
const fallbackCatalogLocale = "en-US"

// CatalogFor returns the catalog for a locale tag, or the fallback catalog.
//
// Human output must render even if a caller passes a tag that was never validated, because
// printing the wrong language beats failing to print the version. Callers that need a hard
// answer use ResolveLocale, which rejects unsupported explicit choices.
func CatalogFor(locale string) *Catalog {
	if catalog, ok := catalogs[locale]; ok {
		return catalog
	}
	return catalogs[fallbackCatalogLocale]
}

// MessageIDs returns every shipped message ID.
func MessageIDs() []MessageID {
	reference := catalogs[fallbackCatalogLocale]
	ids := make([]MessageID, 0, len(reference.messages))
	for id := range reference.messages {
		ids = append(ids, id)
	}
	return ids
}

// ValidateCatalogs reports catalog entries missing from any locale, or extra entries the
// fallback catalog does not define.
//
// Exported because the CLI composes these catalogs with its own messages and needs the same
// guarantee at startup; the package test calls it too.
func ValidateCatalogs() error {
	for locale, catalog := range catalogs {
		for _, id := range MessageIDs() {
			if _, ok := catalog.message(id); !ok {
				return fmt.Errorf("catalog %s is missing message %q", locale, id)
			}
		}
		for id := range catalog.messages {
			if _, ok := catalogs[fallbackCatalogLocale].messages[id]; !ok {
				return fmt.Errorf("catalog %s defines %q, which the fallback catalog does not", locale, id)
			}
		}
	}
	return nil
}
