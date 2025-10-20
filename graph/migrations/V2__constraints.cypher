// V2 - Create constraints and indexes
// Node key constraints enforce uniqueness on (id, tenant_id)

// Node Key Constraints
CREATE CONSTRAINT asset_pk IF NOT EXISTS
FOR (a:Asset) REQUIRE (a.id, a.tenant_id) IS NODE KEY;

CREATE CONSTRAINT finding_pk IF NOT EXISTS
FOR (f:Finding) REQUIRE (f.id, f.tenant_id) IS NODE KEY;

CREATE CONSTRAINT control_pk IF NOT EXISTS
FOR (c:Control) REQUIRE (c.id, c.tenant_id) IS NODE KEY;

CREATE CONSTRAINT threat_pk IF NOT EXISTS
FOR (t:Threat) REQUIRE (t.id, t.tenant_id) IS NODE KEY;

CREATE CONSTRAINT risk_pk IF NOT EXISTS
FOR (r:Risk) REQUIRE (r.id, r.tenant_id) IS NODE KEY;

CREATE CONSTRAINT compliance_pk IF NOT EXISTS
FOR (cr:ComplianceReq) REQUIRE (cr.id, cr.tenant_id) IS NODE KEY;

// Composite Indexes for Performance
CREATE INDEX asset_id IF NOT EXISTS
FOR (a:Asset) ON (a.id, a.tenant_id);

CREATE INDEX finding_id IF NOT EXISTS
FOR (f:Finding) ON (f.id, f.tenant_id);

CREATE INDEX control_id IF NOT EXISTS
FOR (c:Control) ON (c.id, c.tenant_id);

CREATE INDEX phase_name IF NOT EXISTS
FOR (p:Phase) ON (p.name, p.tenant_id);

CREATE INDEX risk_id IF NOT EXISTS
FOR (r:Risk) ON (r.id, r.tenant_id);

// Schema Version Index
CREATE INDEX schema_version IF NOT EXISTS
FOR (n) ON (n.schema_version);

// Status Indexes for Filtering
CREATE INDEX finding_status IF NOT EXISTS
FOR (f:Finding) ON (f.status);

CREATE INDEX finding_severity IF NOT EXISTS
FOR (f:Finding) ON (f.severity);

