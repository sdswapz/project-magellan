# Ontology View Endpoints - Project Magellan

## ✅ New Endpoints Added

Project Magellan now supports **5 ontology view types** with dedicated API endpoints for each!

---

## 🌐 API Endpoints

### 1. List Available Views
**GET** `/api/v1/ontology/views/`

Lists all available ontology view types with descriptions.

**Response**:
```json
{
  "views": [
    {
      "view_type": "pre-production",
      "name": "Pre-Production Ontology",
      "description": "Plan + Build + Verify phases",
      "phases": ["plan", "build", "verify"],
      "focus": "Threat Modeling, SAST, SCA, DAST, IaC",
      "icon": "🔧"
    },
    {
      "view_type": "production",
      "name": "Production Ontology",
      "description": "Operate phase",
      "phases": ["operate"],
      "focus": "Cloud, Container, PTaaS, SIEM",
      "icon": "🚀"
    },
    {
      "view_type": "post-incident",
      "name": "Post-Incident Ontology",
      "description": "Improve phase",
      "phases": ["improve"],
      "focus": "Incident Response, Lessons Learned, Control Tuning",
      "icon": "📈"
    },
    {
      "view_type": "compliance",
      "name": "Compliance Ontologies",
      "description": "Cross-SDLC compliance frameworks",
      "phases": ["all"],
      "focus": "SOC 2, ISO 27001, PCI DSS, NIST 800-53",
      "icon": "✅"
    },
    {
      "view_type": "custom",
      "name": "Custom Ontology",
      "description": "User-defined taxonomy",
      "phases": ["custom"],
      "focus": "Arbitrary user-defined mappings",
      "icon": "⚙️"
    }
  ],
  "total_views": 5
}
```

**Example**:
```bash
curl http://localhost:8002/api/v1/ontology/views/
```

---

### 2. Get Ontology View Graph
**GET** `/api/v1/ontology/views/{view_type}/graph`

Get the graph data for a specific ontology view.

**Path Parameters**:
- `view_type`: One of `pre-production`, `production`, `post-incident`, `compliance`, `custom`

**Query Parameters**:
- `workspace_id` (optional): Filter by workspace
- `project_id` (optional): Filter by project
- `framework` (optional, compliance only): Specific framework (e.g., `soc2`, `iso27001`)

**Headers**:
- `Authorization: Bearer <JWT>` (required)
- `X-Tenant-ID: <uuid>` (required)

**Example Responses**:

#### Pre-Production View
```bash
curl -H "Authorization: Bearer <JWT>" \
     -H "X-Tenant-ID: <uuid>" \
     http://localhost:8002/api/v1/ontology/views/pre-production/graph
```

```json
{
  "view_type": "pre-production",
  "scope": {
    "phases": ["plan", "build", "verify"],
    "focus": "Threat Modeling, SAST, SCA, DAST, IaC",
    "typical_sources": ["Threat Modeling Tools", "SAST", "SCA", "DAST", "IaC Scanners"]
  },
  "nodes": {
    "assets": [...],
    "controls": [...],
    "threats": [...],
    "findings": [...]
  },
  "stats": {
    "total_assets": 15,
    "total_controls": 8,
    "total_threats": 12,
    "open_findings": 24
  }
}
```

#### Production View
```bash
curl -H "Authorization: Bearer <JWT>" \
     -H "X-Tenant-ID: <uuid>" \
     http://localhost:8002/api/v1/ontology/views/production/graph
```

```json
{
  "view_type": "production",
  "scope": {
    "phases": ["operate"],
    "focus": "Cloud Security, Container Security, PTaaS, SIEM",
    "typical_sources": ["Cloud Scanners", "Container Scanners", "PTaaS", "SIEM"]
  },
  "nodes": {
    "assets": [...],
    "controls": [...],
    "threats": [...],
    "findings": [...],
    "risks": [...]
  },
  "stats": {
    "total_assets": 42,
    "total_controls": 18,
    "total_threats": 8,
    "open_findings": 15,
    "active_risks": 6
  }
}
```

#### Post-Incident View
```bash
curl -H "Authorization: Bearer <JWT>" \
     -H "X-Tenant-ID: <uuid>" \
     http://localhost:8002/api/v1/ontology/views/post-incident/graph
```

```json
{
  "view_type": "post-incident",
  "scope": {
    "phases": ["improve"],
    "focus": "Incident Response, Lessons Learned, Control Tuning",
    "typical_sources": ["Incident Reports", "Retrospectives", "Control Assessments"]
  },
  "nodes": {
    "assets": [...],
    "controls": [...],
    "fixed_findings": [...],
    "open_findings": [...],
    "risks": [...]
  },
  "stats": {
    "total_assets": 10,
    "total_controls": 12,
    "fixed_findings_count": 45,
    "open_findings_count": 3,
    "avg_control_effectiveness": 0.85,
    "avg_risk_reduction": 3.2
  },
  "insights": {
    "remediation_velocity": 0.0,
    "control_improvement_trend": "improving"
  }
}
```

#### Compliance View
```bash
curl -H "Authorization: Bearer <JWT>" \
     -H "X-Tenant-ID: <uuid>" \
     http://localhost:8002/api/v1/ontology/views/compliance/graph?framework=soc2
```

```json
{
  "view_type": "compliance",
  "scope": {
    "framework": "soc2",
    "focus": "Evidence, Audit Findings, Policy Mappings",
    "typical_sources": ["Compliance Tools", "Audit Reports", "Policy Docs"]
  },
  "nodes": {
    "compliance_requirements": [...],
    "controls": [...],
    "violations": [...],
    "assets": [...]
  },
  "stats": {
    "total_requirements": 64,
    "satisfied_requirements": 58,
    "compliance_percentage": 90.63,
    "open_violations": 6,
    "total_controls": 42
  }
}
```

---

### 3. Get Compliance Framework Status
**GET** `/api/v1/ontology/compliance/{framework}`

Get compliance status for a specific framework.

**Path Parameters**:
- `framework`: One of `soc2`, `iso27001`, `pci-dss`, `nist-800-53`, etc.

**Headers**:
- `Authorization: Bearer <JWT>` (required)
- `X-Tenant-ID: <uuid>` (required)

**Example**:
```bash
curl -H "Authorization: Bearer <JWT>" \
     -H "X-Tenant-ID: <uuid>" \
     http://localhost:8002/api/v1/ontology/compliance/soc2
```

---

## 📊 Ontology View Types

### 1. **Pre-Production Ontology** 🔧
- **Scope**: Plan + Build + Verify phases
- **Focus**: Threat Modeling, SAST, SCA, DAST, IaC
- **Typical Data Sources**:
  - Threat Modeling Tools
  - SAST (CodeQL, SonarQube, Semgrep)
  - SCA (Snyk, Dependabot)
  - DAST (OWASP ZAP, Burp Suite)
  - IaC Scanners (Checkov, tfsec)

### 2. **Production Ontology** 🚀
- **Scope**: Operate phase
- **Focus**: Cloud, Container, PTaaS, SIEM
- **Typical Data Sources**:
  - Cloud Scanners (Prowler, ScoutSuite)
  - Container Scanners (Trivy, Grype)
  - PTaaS (Cobalt, Bugcrowd)
  - SIEM (Splunk, Datadog Security)

### 3. **Post-Incident Ontology** 📈
- **Scope**: Improve phase
- **Focus**: Incident Response, Lessons Learned, Control Tuning
- **Typical Data Sources**:
  - Incident Reports
  - Retrospective Notes
  - Control Effectiveness Assessments
- **Insights**:
  - Remediation velocity
  - Control improvement trends
  - Risk reduction metrics

### 4. **Compliance Ontologies** ✅
- **Scope**: Cross-SDLC (all phases)
- **Focus**: SOC 2, ISO 27001, PCI DSS, NIST 800-53
- **Typical Data Sources**:
  - Compliance Tools (Vanta, Drata)
  - Audit Reports
  - Policy Documentation
  - Evidence Artifacts
- **Metrics**:
  - Compliance percentage
  - Satisfied vs. unsatisfied requirements
  - Open violations

### 5. **Custom Ontology** ⚙️
- **Scope**: User-defined taxonomy
- **Focus**: Arbitrary user-defined mappings
- **Status**: Coming soon (schema upload endpoint)

---

## 🔌 Integration with Voyager (Frontend)

### Example: Ontology View Selector Component

```typescript
// src/app/dashboard/ontology/page.tsx
import { useState, useEffect } from 'react';

interface OntologyView {
  view_type: string;
  name: string;
  description: string;
  phases: string[];
  focus: string;
  icon: string;
}

export default function OntologyPage() {
  const [views, setViews] = useState<OntologyView[]>([]);
  const [selectedView, setSelectedView] = useState<string>('pre-production');
  const [graphData, setGraphData] = useState(null);

  useEffect(() => {
    // Load available views
    fetch('http://localhost:8002/api/v1/ontology/views/')
      .then(res => res.json())
      .then(data => setViews(data.views));
  }, []);

  useEffect(() => {
    // Load graph for selected view
    if (selectedView) {
      fetch(`http://localhost:8002/api/v1/ontology/views/${selectedView}/graph`, {
        headers: {
          'Authorization': `Bearer ${getToken()}`,
          'X-Tenant-ID': getTenantId()
        }
      })
        .then(res => res.json())
        .then(data => setGraphData(data));
    }
  }, [selectedView]);

  return (
    <div>
      <h1>Security Ontology</h1>
      
      {/* Ontology View Selector */}
      <select value={selectedView} onChange={(e) => setSelectedView(e.target.value)}>
        {views.map(view => (
          <option key={view.view_type} value={view.view_type}>
            {view.icon} {view.name}
          </option>
        ))}
      </select>

      {/* Graph Visualization */}
      {graphData && (
        <OntologyGraph data={graphData} />
      )}
    </div>
  );
}
```

---

## 🚀 Deployment Status

✅ **Ontology View Service**: Implemented  
✅ **API Endpoints**: Added (3 new endpoints)  
✅ **OpenAPI Documentation**: Updated  
✅ **URL Routing**: Configured  
✅ **Server Running**: http://localhost:8002  
✅ **API Docs**: http://localhost:8002/api/docs/  

---

## 📝 Example Usage

### 1. List all available views
```bash
curl http://localhost:8002/api/v1/ontology/views/
```

### 2. Get Pre-Production ontology
```bash
curl -H "Authorization: Bearer eyJ..." \
     -H "X-Tenant-ID: 123e4567-e89b-12d3-a456-426614174000" \
     http://localhost:8002/api/v1/ontology/views/pre-production/graph
```

### 3. Get Production ontology
```bash
curl -H "Authorization: Bearer eyJ..." \
     -H "X-Tenant-ID: 123e4567-e89b-12d3-a456-426614174000" \
     http://localhost:8002/api/v1/ontology/views/production/graph
```

### 4. Get SOC 2 compliance status
```bash
curl -H "Authorization: Bearer eyJ..." \
     -H "X-Tenant-ID: 123e4567-e89b-12d3-a456-426614174000" \
     http://localhost:8002/api/v1/ontology/compliance/soc2
```

---

## ✨ What's Next

- [ ] Seed compliance framework requirements (SOC 2, ISO 27001)
- [ ] Add custom ontology schema upload endpoint
- [ ] Implement remediation velocity calculation
- [ ] Add control effectiveness trend analysis
- [ ] Create Grafana dashboards for each ontology view
- [ ] Build Voyager UI components for ontology visualization

---

**Project Magellan now supports 5 ontology view types!** 🎉

