package domain_test

import (
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
)

func TestRolePermissionMatrix(t *testing.T) {
	t.Parallel()
	cases := []struct {
		role       domain.Role
		permission domain.Permission
		allowed    bool
	}{
		{domain.RoleOwner, domain.PermissionUsersManage, true},
		{domain.RoleAdmin, domain.PermissionUsersManage, true},
		{domain.RoleOperator, domain.PermissionUsersManage, false},
		{domain.RoleViewer, domain.PermissionUsersManage, false},
		{domain.RoleAdmin, domain.PermissionOIDCManage, true},
		{domain.RoleOperator, domain.PermissionOIDCManage, false},
		{domain.RoleViewer, domain.PermissionFleetRead, true},
		{domain.RoleViewer, domain.PermissionFleetOperate, false},
		{domain.RoleViewer, domain.PermissionNodesMetricsRead, false},
		{domain.RoleOperator, domain.PermissionNodesMetricsRead, true},
		{domain.RoleOwner, domain.PermissionNodesMetricsRead, true},
	}
	for _, testCase := range cases {
		if got := domain.RoleAllows(testCase.role, testCase.permission); got != testCase.allowed {
			t.Errorf("RoleAllows(%s, %s) = %v, want %v", testCase.role, testCase.permission, got, testCase.allowed)
		}
	}
	if domain.RoleAllows(domain.Role("custom"), domain.PermissionFleetRead) {
		t.Error("an undeclared role must grant nothing")
	}
}

func TestScopeCovers(t *testing.T) {
	t.Parallel()
	instance := domain.InstanceScope()
	nodeA, err := domain.NewResourceScope(domain.ScopeType("node"), "node-a")
	if err != nil {
		t.Fatalf("node scope: %v", err)
	}
	nodeB, err := domain.NewResourceScope(domain.ScopeType("node"), "node-b")
	if err != nil {
		t.Fatalf("node scope: %v", err)
	}
	if !domain.ScopeCovers([]domain.ResourceScope{instance}, []domain.ResourceScope{nodeA}) {
		t.Error("instance scope must cover a node")
	}
	if !domain.ScopeCovers([]domain.ResourceScope{nodeA}, []domain.ResourceScope{nodeA}) {
		t.Error("a matching node scope must cover itself")
	}
	if domain.ScopeCovers([]domain.ResourceScope{nodeA}, []domain.ResourceScope{nodeB}) {
		t.Error("a different node scope must not cover another node")
	}
	if !domain.ScopeCovers(nil, nil) {
		t.Error("an empty target is instance-wide and must be covered")
	}
}

func TestPasswordPolicy(t *testing.T) {
	t.Parallel()
	if err := domain.ValidatePassword(strings.Repeat("a", 15), "owner"); err == nil {
		t.Error("a 15-character credential must be refused")
	}
	if err := domain.ValidatePassword(strings.Repeat("a", 16), "owner"); err != nil {
		t.Errorf("a 16-character credential was refused: %v", err)
	}
	if err := domain.ValidatePassword("Owner", "owner"); err == nil {
		t.Error("a credential equal to the username (case-insensitive) must be refused")
	}
	if err := domain.ValidatePassword(" leading-space-value ", "owner"); err == nil {
		t.Error("a credential with leading/trailing whitespace must be refused")
	}
	if err := domain.ValidatePassword("passwordpassword", "owner"); err == nil {
		t.Error("a denylisted credential must be refused")
	}
}

func TestSessionPolicyLifetimes(t *testing.T) {
	t.Parallel()
	policy := domain.DefaultSessionPolicy()
	if err := policy.Validate(); err != nil {
		t.Fatalf("default policy invalid: %v", err)
	}
	ownerIdle, ownerAbsolute := policy.Lifetimes(domain.RoleOwner)
	if ownerIdle != 15*time.Minute || ownerAbsolute != 8*time.Hour {
		t.Errorf("owner lifetimes = %s/%s, want 15m/8h", ownerIdle, ownerAbsolute)
	}
	viewerIdle, viewerAbsolute := policy.Lifetimes(domain.RoleViewer)
	if viewerIdle != 30*time.Minute || viewerAbsolute != 12*time.Hour {
		t.Errorf("viewer lifetimes = %s/%s, want 30m/12h", viewerIdle, viewerAbsolute)
	}
	if err := (domain.SessionPolicy{Idle: 0, Absolute: time.Hour}).Validate(); err == nil {
		t.Error("a zero idle lifetime must be refused")
	}
	if err := (domain.SessionPolicy{Idle: 2 * time.Hour, Absolute: time.Hour}).Validate(); err == nil {
		t.Error("an idle lifetime longer than the absolute lifetime must be refused")
	}
}

func TestFreshMFAWindow(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	session := domain.Session{MFAAt: now.Add(-time.Minute)}
	if !domain.HasFreshMFA(session, now) {
		t.Error("one-minute-old MFA must be fresh")
	}
	for _, at := range []time.Time{now.Add(-5 * time.Minute), now.Add(time.Nanosecond)} {
		if domain.HasFreshMFA(domain.Session{MFAAt: at}, now) {
			t.Errorf("verification at %v must be refused", at)
		}
	}
	session.MFAAt = now.Add(-10 * time.Minute)
	if domain.HasFreshMFA(session, now) {
		t.Error("ten-minute-old MFA must not be fresh")
	}
	if domain.HasFreshMFA(domain.Session{}, now) {
		t.Error("a zero MFA time must not be fresh")
	}
}

func TestValidateRedirectAfter(t *testing.T) {
	t.Parallel()
	for _, valid := range []string{"", "/", "/account", "/nodes/node-a?tab=log"} {
		if err := domain.ValidateRedirectAfter(valid); err != nil {
			t.Errorf("ValidateRedirectAfter(%q) = %v", valid, err)
		}
	}
	for _, invalid := range []string{"https://evil.example", "//evil.example", "\\\\evil", "/ok\r\nLocation: https://evil"} {
		if err := domain.ValidateRedirectAfter(invalid); err == nil {
			t.Errorf("ValidateRedirectAfter(%q) accepted an open redirect", invalid)
		}
	}
}

func TestValidateOIDCIssuerBinding(t *testing.T) {
	t.Parallel()
	if err := domain.ValidateOIDCIssuerBinding("https://idp.example.com", "subject-1"); err != nil {
		t.Errorf("valid binding rejected: %v", err)
	}
	for _, pair := range [][2]string{{"", "subject"}, {"https://idp", ""}, {"https://idp", "subject\ninjected"}} {
		if err := domain.ValidateOIDCIssuerBinding(pair[0], pair[1]); err == nil {
			t.Errorf("invalid binding %q/%q accepted", pair[0], pair[1])
		}
	}
}

func TestUserValidation(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	user := domain.User{
		ID: "11111111-1111-4111-8111-111111111111", Username: "owner", Role: domain.RoleOwner,
		Status: domain.UserStatusActive, Scopes: []domain.ResourceScope{domain.InstanceScope()},
		CreatedAt: now, UpdatedAt: now,
	}
	if err := user.Validate(); err != nil {
		t.Fatalf("valid user rejected: %v", err)
	}
	badRole := user
	badRole.Role = domain.Role("superuser")
	if err := badRole.Validate(); err == nil {
		t.Error("an undeclared role must be refused")
	}
	badScope := user
	badScope.Scopes = []domain.ResourceScope{{Type: domain.ScopeType("node")}}
	if err := badScope.Validate(); err == nil {
		t.Error("a non-instance scope without an id must be refused")
	}
	if !user.Can(domain.PermissionUsersManage) {
		t.Error("an active owner must be allowed to manage users")
	}
	user.Status = domain.UserStatusDisabled
	if user.Can(domain.PermissionUsersManage) {
		t.Error("a disabled account must grant no permission")
	}
}
