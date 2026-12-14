-- 0026_dryrun_impact_provenance.sql
--
-- Reproducible impact provenance for immutable Dry Run plans (Issue #42).
--
-- The frozen impact snapshot is already part of the plan content and its fingerprint. Execution
-- also needs the analysis *input* (the seed resources, depth and relationship types) so it can
-- re-run Issue #41's analysis and compare the content digest before binding the plan to a task.
-- The content digest is stored as `graph_version`: a material graph change changes it, while an
-- unrelated relationship change does not.
--
-- The column is additive and defaults to `{}`, which is the legacy/no-provenance row shape. A
-- database that never creates a plan is unaffected. Because the value must never change under an
-- approval, a trigger makes it write-once, matching the existing content-immutability rule.

ALTER TABLE plans ADD COLUMN impact_provenance TEXT NOT NULL DEFAULT '{}'
	CHECK (json_valid(impact_provenance) AND json_type(impact_provenance) = 'object');

CREATE TRIGGER plans_impact_provenance_immutable
BEFORE UPDATE OF impact_provenance
ON plans
WHEN OLD.impact_provenance <> NEW.impact_provenance
BEGIN
	SELECT RAISE(ABORT, 'plans.impact_provenance is immutable: it records how the approved snapshot was produced');
END;
