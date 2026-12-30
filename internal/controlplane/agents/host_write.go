package agents

import "github.com/sagehou/FleetOps/internal/domain"

// Revoking a server capability removes the corresponding explicit writes.
// A temporary change to a poll's local declaration never enters this path.
func withdrawnWrites(before []domain.AgentCapability, retained map[domain.AgentCapabilityKind]struct{}) []domain.Permission {
	lost := domain.NewPermissionSet()
	operations := append(domain.ControlledOperations(), domain.ControlledOperation{Name: domain.OperationPackageUpgrade})
	for _, capability := range before {
		if _, ok := retained[capability.Kind]; ok {
			continue
		}
		for _, operation := range operations {
			permission, kind, known := domain.HostWriteRequirement(operation.Name)
			if known && kind == capability.Kind {
				lost.Add(permission)
			}
		}
	}
	return lost.Sorted()
}
