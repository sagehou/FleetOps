package domain

// MCP client configuration records owned by Issue #39.
//
// The record is metadata only: an alias, the chosen client profile, the deployment endpoint, the
// credential *reference* and the contract revision the generated template targets. It never holds
// a credential value or a generated file: the template is rendered on read from this record and
// the current contract, and the secret lives in the operator's keystore.

// MCPClientConfig is one stored client configuration of one account.
//
// Alias is unique per owner, not globally: two accounts may each call their own installation
// "prod", and the authorization rule is ownership rather than a shared namespace.
type MCPClientConfig struct {
	// ID is the stable record identifier.
	ID string
	// OwnerUserID is the account that owns the record. Only that account may read or change it.
	OwnerUserID UserID
	// Alias names the FleetOps instance inside the client configuration.
	Alias string
	// Profile is the supported client profile identifier.
	Profile string
	// Endpoint is the MCP endpoint the generated entry points at.
	Endpoint string
	// AuthKind is `static_token` or `oauth_client`.
	AuthKind string
	// CredentialRef is the public credential identifier or an operator label. Never a secret.
	CredentialRef string
	// Scopes are the permissions the generated entry declares.
	Scopes []string
	// ContractVersion is the MCP contract revision recorded when the record was written.
	ContractVersion string
	// CreatedAt and UpdatedAt are the record lifecycle instants.
	CreatedAt Timestamp
	UpdatedAt Timestamp
}
