-- Platform virtualization reported by the Agent.
--
-- The value comes from the Agent's procfs hypervisor detection (the CPU `hypervisor`
-- flag plus the DMI product name), with the literal `none` when no hypervisor is present.
-- It is reported data and deliberately not constrained to an enum: the contract keeps the
-- set of values open. Existing nodes get the empty string, which means "not reported";
-- that is distinct from a reported `none`.
ALTER TABLE nodes ADD COLUMN platform_virtualization TEXT NOT NULL DEFAULT '';
