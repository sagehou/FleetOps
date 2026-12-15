package mcp

import (
	"context"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Tool names for the instance-level Skill surface. They are stable machine identifiers.
const (
	// ToolListSkills lists the installed Skill copies visible to the caller.
	ToolListSkills = "fleetops_list_skills"
	// ToolInvokeSkill renders one Skill with validated parameters and authorized context.
	ToolInvokeSkill = "fleetops_invoke_skill"
)

// skillCatalogue returns the read-only Skill tools.
//
// Both tools map to skills.read. The Skill service re-checks the declaration's required
// permissions, an Agent's capability ceiling and every dynamic Resource on each call, so the MCP
// authorization layer is the catalogue gate, not the whole decision.
func skillCatalogue() []toolDescriptor {
	return []toolDescriptor{
		{
			Name:   ToolListSkills,
			Action: ActionListSkills,
			Title:  "List installed Skills",
			Description: "List the declarative, instance-level Skill guidance this caller may read. " +
				"A Skill is usage guidance, not an execution surface: no command or script is run.",
			InputSchema: listSkillsSchema(),
			Annotations: readOnlyAnnotations("List installed Skills"),
			FleetOps:    readOnlyMetadata("instance"),
			Mutating:    ptr(false),
		},
		{
			Name:   ToolInvokeSkill,
			Action: ActionInvokeSkill,
			Title:  "Render a Skill",
			Description: "Render one installed Skill for the caller. Declared parameters are " +
				"validated against the closed schema and any dynamic context contains only the " +
				"Resources the caller may read right now. The rendered guide remains guidance: " +
				"changes still go through the approved operation tools.",
			InputSchema: invokeSkillSchema(),
			Annotations: readOnlyAnnotations("Render a Skill"),
			FleetOps:    readOnlyMetadata("instance"),
			Mutating:    ptr(false),
		},
	}
}

// listSkillsSchema declares the Skill catalogue page.
func listSkillsSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"limit": map[string]any{
				"type":        "integer",
				"minimum":     1,
				"default":     defaultPageLimit,
				"description": "Page size. Larger requests are clamped to the maximum.",
			},
			"cursor": map[string]any{
				"type":        "string",
				"maxLength":   512,
				"description": "Opaque cursor from the previous page. Must not be parsed.",
			},
		},
	}
}

// invokeSkillSchema declares the closed Skill invocation input. The nested parameters object is
// intentionally open because the declaration itself defines the closed parameter names; the
// service validates every supplied name against that declaration.
func invokeSkillSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"name"},
		"properties": map[string]any{
			"name": map[string]any{
				"type":        "string",
				"minLength":   2,
				"maxLength":   64,
				"description": "Stable lowercase Skill name.",
			},
			"scope": map[string]any{
				"type":        "string",
				"enum":        []string{string(domain.SkillInstallScopeGlobal), string(domain.SkillInstallScopeProject)},
				"description": "Installation scope; defaults to the user-level global scope.",
			},
			"scope_key": map[string]any{
				"type":        "string",
				"maxLength":   64,
				"description": "Project key when scope is project.",
			},
			"parameters": map[string]any{
				"type":                 "object",
				"additionalProperties": true,
				"description":          "Declared string parameter values; unknown names are refused.",
			},
		},
	}
}

type skillToolItem struct {
	Name                 string                       `json:"name"`
	Version              string                       `json:"version"`
	Description          string                       `json:"description,omitempty"`
	TemplateKind         string                       `json:"template_kind"`
	Source               domain.SkillSource           `json:"source"`
	ContentSHA256        string                       `json:"content_sha256"`
	Scope                string                       `json:"scope"`
	ScopeKey             string                       `json:"scope_key,omitempty"`
	Pinned               bool                         `json:"pinned"`
	Parameters           []domain.SkillParameter      `json:"parameters,omitempty"`
	RequiredPermissions  []domain.Permission          `json:"required_permissions,omitempty"`
	RequiredCapabilities []domain.AgentCapabilityKind `json:"required_capabilities,omitempty"`
}

type skillListView struct {
	Items []skillToolItem `json:"items"`
	Page  PageView        `json:"page"`
}

type skillContextView struct {
	ID          string  `json:"id"`
	Kind        string  `json:"kind"`
	NodeID      *string `json:"node_id,omitempty"`
	DisplayName string  `json:"display_name,omitempty"`
}

type skillInvocationView struct {
	Name          string             `json:"name"`
	Version       string             `json:"version"`
	Source        domain.SkillSource `json:"source"`
	ContentSHA256 string             `json:"content_sha256"`
	Content       string             `json:"content"`
	Context       []skillContextView `json:"context,omitempty"`
	Untrusted     bool               `json:"untrusted"`
}

func (s *Server) toolListSkills(ctx context.Context, actor app.Actor, arguments map[string]any) (any, *protocolFailure) {
	limit, cursor, err := pageArguments(arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	if s.services.Skills == nil {
		return failureResult(contract.ErrorCodeDependencyUnavailable,
			"the Skill service is not wired in this deployment", "contact_owner"), nil
	}
	result, err := s.services.Skills.ListSkills(ctx, actor, app.SkillFilter{}, newPageRequest(limit, cursor))
	if err != nil {
		return serviceFailure(err), nil
	}
	items := make([]skillToolItem, 0, len(result.Items))
	for _, view := range result.Items {
		items = append(items, toSkillToolItem(view))
	}
	return boundedResult(skillListView{Items: items, Page: toPageView(result.Page)}), nil
}

func (s *Server) toolInvokeSkill(ctx context.Context, actor app.Actor, arguments map[string]any) (any, *protocolFailure) {
	name, err := requiredStringArgument("name", arguments, 64)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	scope, _, err := optionalStringArgument("scope", arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	scopeKey, _, err := optionalStringArgument("scope_key", arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	parameters, err := skillParametersArgument(arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	if s.services.Skills == nil {
		return failureResult(contract.ErrorCodeDependencyUnavailable,
			"the Skill service is not wired in this deployment", "contact_owner"), nil
	}
	invocation, err := s.services.Skills.InvokeSkill(ctx, actor, app.SkillInvokeInput{
		Name: strings.TrimSpace(name), Scope: domain.SkillInstallScope(scope),
		ScopeKey: scopeKey, Parameters: parameters,
	})
	if err != nil {
		return serviceFailure(err), nil
	}
	contextViews := make([]skillContextView, 0, len(invocation.Context))
	for _, resource := range invocation.Context {
		view := skillContextView{
			ID: string(resource.ID), Kind: string(resource.Kind), DisplayName: resource.DisplayName,
		}
		if resource.NodeID != nil {
			nodeID := string(*resource.NodeID)
			view.NodeID = &nodeID
		}
		contextViews = append(contextViews, view)
	}
	return boundedResult(skillInvocationView{
		Name: invocation.Name, Version: invocation.Version, Source: invocation.Source,
		ContentSHA256: invocation.ContentSHA256, Content: invocation.Content,
		Context: contextViews, Untrusted: true,
	}), nil
}

func toSkillToolItem(view app.SkillInstallView) skillToolItem {
	return skillToolItem{
		Name: view.Skill.Name, Version: view.Install.Version, Description: view.Skill.Description,
		TemplateKind: string(view.Skill.TemplateKind), Source: view.Revision.Source,
		ContentSHA256: view.Install.ContentSHA256, Scope: string(view.Install.Scope),
		ScopeKey: view.Install.ScopeKey, Pinned: view.Install.Pinned,
		Parameters:           view.Revision.Declaration.Parameters,
		RequiredPermissions:  view.Revision.Declaration.RequiredPermissions,
		RequiredCapabilities: view.Revision.Declaration.RequiredCapabilities,
	}
}

func skillParametersArgument(arguments map[string]any) (map[string]string, error) {
	raw, ok := arguments["parameters"]
	if !ok || raw == nil {
		return nil, nil
	}
	object, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("parameters must be an object")
	}
	parameters := make(map[string]string, len(object))
	for name, value := range object {
		text, err := stringValue("parameters."+name, value)
		if err != nil {
			return nil, err
		}
		parameters[name] = text
	}
	return parameters, nil
}
