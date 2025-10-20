"""Django admin configuration for ontology models"""
from django.contrib import admin
from ontology.models import (
    OntologyAsset, ThreatModel, SecurityControl, RiskNode,
    ArtifactRef, FindingObservation, NormalizationFingerprint,
    ComplianceRequirement
)


@admin.register(OntologyAsset)
class OntologyAssetAdmin(admin.ModelAdmin):
    list_display = ['name', 'asset_type', 'phase', 'criticality', 'tenant_id', 'created_at']
    list_filter = ['asset_type', 'phase', 'criticality']
    search_fields = ['name', 'slug', 'tenant_id']
    readonly_fields = ['id', 'neo4j_node_id', 'created_at', 'updated_at']


@admin.register(ThreatModel)
class ThreatModelAdmin(admin.ModelAdmin):
    list_display = ['title', 'threat_category', 'risk_score', 'likelihood', 'impact', 'status']
    list_filter = ['threat_category', 'status', 'likelihood', 'impact']
    search_fields = ['title', 'tenant_id']
    readonly_fields = ['id', 'neo4j_node_id', 'risk_score', 'created_at', 'updated_at']


@admin.register(SecurityControl)
class SecurityControlAdmin(admin.ModelAdmin):
    list_display = ['name', 'control_type', 'phase', 'implementation_status', 'effectiveness_score']
    list_filter = ['control_type', 'phase', 'implementation_status']
    search_fields = ['name', 'slug', 'tenant_id']
    readonly_fields = ['id', 'neo4j_node_id', 'effectiveness_score', 'created_at', 'updated_at']


@admin.register(RiskNode)
class RiskNodeAdmin(admin.ModelAdmin):
    list_display = ['asset', 'threat', 'inherent_risk', 'residual_risk', 'risk_delta', 'status']
    list_filter = ['status', 'calc_version']
    search_fields = ['asset__name', 'threat__title', 'tenant_id']
    readonly_fields = ['id', 'neo4j_node_id', 'created_at', 'updated_at']


@admin.register(ArtifactRef)
class ArtifactRefAdmin(admin.ModelAdmin):
    list_display = ['sha256', 'content_type', 'size', 'redaction_level', 'created_at']
    list_filter = ['content_type', 'redaction_level']
    search_fields = ['uri', 'sha256', 'tenant_id']
    readonly_fields = ['id', 'neo4j_node_id', 'created_at']


@admin.register(FindingObservation)
class FindingObservationAdmin(admin.ModelAdmin):
    list_display = ['finding_id', 'tool', 'severity', 'seen_at', 'connector_id']
    list_filter = ['tool', 'severity', 'seen_at']
    search_fields = ['finding_id', 'tool', 'tenant_id']
    readonly_fields = ['id', 'created_at']


@admin.register(NormalizationFingerprint)
class NormalizationFingerprintAdmin(admin.ModelAdmin):
    list_display = ['hash', 'scope_key', 'finding_id', 'normalization_method', 'created_at']
    list_filter = ['normalization_method']
    search_fields = ['hash', 'scope_key', 'finding_id', 'tenant_id']
    readonly_fields = ['id', 'created_at']


@admin.register(ComplianceRequirement)
class ComplianceRequirementAdmin(admin.ModelAdmin):
    list_display = ['framework', 'control_ref', 'title', 'tenant_id']
    list_filter = ['framework']
    search_fields = ['framework', 'control_ref', 'title', 'tenant_id']
    readonly_fields = ['id', 'neo4j_node_id', 'created_at', 'updated_at']
