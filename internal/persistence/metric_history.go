package persistence

import "github.com/sagehou/FleetOps/internal/domain"

// MetricHistoryFilter restricts a raw read to a single node and a closed UTC
// interval. An empty grant denies the read, including for a known node.
type MetricHistoryFilter struct {
	NodeID     domain.NodeID
	Scope      domain.NodeScopeGrant
	From       domain.Timestamp
	To         domain.Timestamp
	Categories []domain.MetricCategory
}

// MetricHistoryBudget bounds the candidate set before point selection.
const MetricHistoryBudget = 2000
