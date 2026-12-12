-- 0007_auth.sql
--
-- Native authentication, sessions, MFA, first-run setup and optional OIDC (Issue #8).
--
-- Additive and independently named, as the parallel-work rules require: the base schema (0001)
-- and profile preferences (0002) are untouched. The `users` row remains the identity anchor; every
-- credential, factor, session and external binding lives in its own table, so no directory or
-- preference statement can name a credential column even by accident.
--
-- The identity key for an external provider is (issuer, subject). There is deliberately no email
-- column on oidc_identities: a matching email is not ownership evidence and must never link an
-- account. `issuer` is unique per provider table row and (issuer, subject) is globally unique.

CREATE TABLE instance_state (
	id                    TEXT NOT NULL PRIMARY KEY CHECK (id = 'instance'),
	instance_id           TEXT NOT NULL UNIQUE,
	setup_completed_at    TEXT,
	setup_token_hash      TEXT,
	setup_token_created_at TEXT,
	created_at            TEXT NOT NULL,
	CHECK (length(instance_id) = 36 AND instance_id = lower(instance_id)),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (setup_completed_at IS NULL OR (length(setup_completed_at) >= 20 AND substr(setup_completed_at, -1) = 'Z')),
	CHECK ((setup_token_hash IS NULL) = (setup_token_created_at IS NULL)),
	CHECK (setup_token_hash IS NULL OR length(setup_token_hash) = 64)
) STRICT;

CREATE TABLE setup_challenges (
	id            TEXT NOT NULL PRIMARY KEY,
	token_hash    TEXT NOT NULL UNIQUE,
	username      TEXT NOT NULL,
	display_name  TEXT NOT NULL DEFAULT '',
	email         TEXT,
	password_hash TEXT NOT NULL,
	totp_secret   TEXT NOT NULL,
	created_at    TEXT NOT NULL,
	expires_at    TEXT NOT NULL,
	consumed_at   TEXT,
	attempts      INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
	bound_origin  TEXT NOT NULL,
	CHECK (length(token_hash) = 64),
	CHECK (username <> ''),
	CHECK (length(password_hash) > 0),
	CHECK (length(totp_secret) > 0),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(expires_at) >= 20 AND substr(expires_at, -1) = 'Z')
) STRICT;
CREATE INDEX setup_challenges_expiry ON setup_challenges (expires_at) WHERE consumed_at IS NULL;

CREATE TABLE user_credentials (
	user_id          TEXT NOT NULL PRIMARY KEY
		REFERENCES users (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	password_hash    TEXT NOT NULL,
	password_changed_at TEXT NOT NULL,
	last_login_at    TEXT,
	CHECK (length(password_hash) > 0),
	CHECK (length(password_changed_at) >= 20 AND substr(password_changed_at, -1) = 'Z'),
	CHECK (last_login_at IS NULL OR (length(last_login_at) >= 20 AND substr(last_login_at, -1) = 'Z'))
) STRICT;

CREATE TABLE user_roles (
	user_id    TEXT NOT NULL PRIMARY KEY
		REFERENCES users (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	role       TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'operator', 'viewer')),
	granted_at TEXT NOT NULL,
	granted_by TEXT,
	CHECK (length(granted_at) >= 20 AND substr(granted_at, -1) = 'Z')
) STRICT;
CREATE INDEX user_roles_role ON user_roles (role);

CREATE TABLE user_scopes (
	user_id    TEXT NOT NULL
		REFERENCES users (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	scope_type TEXT NOT NULL CHECK (scope_type IN ('instance', 'node_group', 'node', 'resource')),
	scope_id   TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (user_id, scope_type, scope_id),
	CHECK (scope_type = 'instance' OR scope_id <> ''),
	CHECK (scope_type <> 'instance' OR scope_id = '')
) STRICT;

CREATE TABLE user_totp (
	user_id        TEXT NOT NULL PRIMARY KEY
		REFERENCES users (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	secret         TEXT NOT NULL,
	confirmed_at   TEXT,
	last_used_step INTEGER NOT NULL DEFAULT 0 CHECK (last_used_step >= 0),
	created_at     TEXT NOT NULL,
	CHECK (length(secret) >= 16),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z')
) STRICT;

CREATE TABLE user_recovery_codes (
	id         TEXT NOT NULL PRIMARY KEY,
	user_id    TEXT NOT NULL
		REFERENCES users (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	code_hash  TEXT NOT NULL,
	created_at TEXT NOT NULL,
	used_at    TEXT,
	UNIQUE (user_id, code_hash),
	CHECK (length(code_hash) = 64),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z')
) STRICT;
CREATE INDEX user_recovery_codes_unused ON user_recovery_codes (user_id) WHERE used_at IS NULL;

CREATE TABLE sessions (
	id                  TEXT NOT NULL PRIMARY KEY,
	user_id             TEXT NOT NULL
		REFERENCES users (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	token_hash          TEXT NOT NULL UNIQUE,
	csrf_secret         TEXT NOT NULL,
	created_at          TEXT NOT NULL,
	last_seen_at        TEXT NOT NULL,
	mfa_at              TEXT NOT NULL,
	idle_expires_at     TEXT NOT NULL,
	absolute_expires_at TEXT NOT NULL,
	revoked_at          TEXT,
	revoke_reason       TEXT NOT NULL DEFAULT '',
	bound_origin        TEXT NOT NULL,
	instance_id         TEXT NOT NULL,
	user_agent          TEXT NOT NULL DEFAULT '',
	source_ip_hash      TEXT NOT NULL DEFAULT '',
	CHECK (length(token_hash) = 64),
	CHECK (length(csrf_secret) >= 32),
	CHECK (length(bound_origin) > 0),
	CHECK (length(instance_id) = 36),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(mfa_at) >= 20 AND substr(mfa_at, -1) = 'Z'),
	CHECK (length(idle_expires_at) >= 20 AND substr(idle_expires_at, -1) = 'Z'),
	CHECK (length(absolute_expires_at) >= 20 AND substr(absolute_expires_at, -1) = 'Z')
) STRICT;
CREATE INDEX sessions_user_active ON sessions (user_id) WHERE revoked_at IS NULL;
CREATE INDEX sessions_absolute_expiry ON sessions (absolute_expires_at) WHERE revoked_at IS NULL;

CREATE TABLE mfa_challenges (
	id                  TEXT NOT NULL PRIMARY KEY,
	token_hash          TEXT NOT NULL UNIQUE,
	user_id             TEXT NOT NULL
		REFERENCES users (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	purpose             TEXT NOT NULL CHECK (purpose IN ('login', 'enroll')),
	pending_totp_secret TEXT,
	created_at          TEXT NOT NULL,
	expires_at          TEXT NOT NULL,
	consumed_at         TEXT,
	attempts            INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
	bound_origin        TEXT NOT NULL,
	CHECK (length(token_hash) = 64),
	CHECK (purpose <> 'enroll' OR (pending_totp_secret IS NOT NULL AND pending_totp_secret <> '')),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(expires_at) >= 20 AND substr(expires_at, -1) = 'Z')
) STRICT;
CREATE INDEX mfa_challenges_expiry ON mfa_challenges (expires_at) WHERE consumed_at IS NULL;

CREATE TABLE oidc_providers (
	id                TEXT NOT NULL PRIMARY KEY,
	slug              TEXT NOT NULL UNIQUE,
	display_name      TEXT NOT NULL,
	issuer            TEXT NOT NULL UNIQUE,
	client_id         TEXT NOT NULL,
	client_secret_ref TEXT NOT NULL,
	scopes            TEXT NOT NULL DEFAULT '["openid","profile","email"]'
		CHECK (json_valid(scopes) AND json_type(scopes) = 'array'),
	redirect_uri      TEXT NOT NULL,
	enabled           INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
	trust_idp_mfa     INTEGER NOT NULL DEFAULT 0 CHECK (trust_idp_mfa IN (0, 1)),
	auto_provision    INTEGER NOT NULL DEFAULT 0 CHECK (auto_provision IN (0, 1)),
	allowlist         TEXT NOT NULL DEFAULT '[]'
		CHECK (json_valid(allowlist) AND json_type(allowlist) = 'array'),
	created_at        TEXT NOT NULL,
	updated_at        TEXT NOT NULL,
	created_by        TEXT,
	CHECK (length(slug) >= 2),
	CHECK (length(issuer) > 0),
	CHECK (length(client_id) > 0),
	CHECK (length(client_secret_ref) > 0),
	CHECK (length(redirect_uri) > 0),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z')
) STRICT;

CREATE TABLE oidc_identities (
	id          TEXT NOT NULL PRIMARY KEY,
	provider_id TEXT NOT NULL
		REFERENCES oidc_providers (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	issuer      TEXT NOT NULL,
	subject     TEXT NOT NULL,
	user_id     TEXT NOT NULL
		REFERENCES users (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	linked_at   TEXT NOT NULL,
	-- The global identity key. Two providers cannot claim the same issuer, and one subject at one
	-- issuer maps to exactly one FleetOps account.
	UNIQUE (issuer, subject),
	-- One binding per provider per account keeps the account view unambiguous.
	UNIQUE (user_id, provider_id),
	CHECK (length(issuer) > 0),
	CHECK (length(subject) > 0),
	CHECK (length(linked_at) >= 20 AND substr(linked_at, -1) = 'Z')
) STRICT;
CREATE INDEX oidc_identities_user ON oidc_identities (user_id);

CREATE TABLE oidc_transactions (
	state_hash     TEXT NOT NULL PRIMARY KEY,
	provider_id    TEXT NOT NULL
		REFERENCES oidc_providers (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	nonce          TEXT NOT NULL,
	code_verifier  TEXT NOT NULL,
	redirect_uri   TEXT NOT NULL,
	redirect_after TEXT NOT NULL DEFAULT '',
	mode           TEXT NOT NULL CHECK (mode IN ('login', 'link')),
	user_id        TEXT,
	created_at     TEXT NOT NULL,
	expires_at     TEXT NOT NULL,
	consumed_at    TEXT,
	bound_origin   TEXT NOT NULL,
	CHECK (length(state_hash) = 64),
	CHECK (length(nonce) > 0),
	CHECK (length(code_verifier) >= 32),
	CHECK (mode <> 'link' OR (user_id IS NOT NULL AND user_id <> '')),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(expires_at) >= 20 AND substr(expires_at, -1) = 'Z')
) STRICT;
CREATE INDEX oidc_transactions_expiry ON oidc_transactions (expires_at) WHERE consumed_at IS NULL;

CREATE TABLE auth_idempotency (
	user_id     TEXT NOT NULL,
	endpoint    TEXT NOT NULL,
	key_hash    TEXT NOT NULL,
	body_hash   TEXT NOT NULL,
	created_at  TEXT NOT NULL,
	status_code INTEGER NOT NULL,
	response    TEXT NOT NULL CHECK (json_valid(response) AND json_type(response) = 'object'),
	PRIMARY KEY (user_id, endpoint, key_hash),
	CHECK (length(key_hash) = 64),
	CHECK (length(body_hash) = 64),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z')
) STRICT;
