// Package telemetry implements the Agent's telemetry collection and delivery path.
//
// It maps host samples onto the generated contract types, keeps ordinary metrics in a
// bounded in-memory buffer, moves complete batches into the Issue #5 durable outbox, and
// deletes a row only after the Control Plane acknowledges it. The package never invents a
// wire shape: it sends the generated MetricBatch, EventReport, InventoryReport and
// HeartbeatRequest types, and it requires an injected signer before any request is made.
package telemetry
