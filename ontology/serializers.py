"""
Serializers for ontology models
"""
from rest_framework import serializers
from .models import (
    OntologyAsset, ThreatModel, SecurityControl, RiskNode,
    VulnerabilityDatabase, SecurityStandard, OpenDatasetSource,
    DemoDataProfile, LoadTestScenario, DatasetIngestionLog,
    # Global reference models
    GlobalVulnerabilityDatabase, GlobalSecurityStandard,
    TenantVulnerabilityMetadata, TenantSecurityStandardMetadata
)


class OntologyAssetSerializer(serializers.ModelSerializer):
    class Meta:
        model = OntologyAsset
        fields = '__all__'
        read_only_fields = ('id', 'created_at', 'updated_at', 'neo4j_node_id')


class ThreatModelSerializer(serializers.ModelSerializer):
    class Meta:
        model = ThreatModel
        fields = '__all__'
        read_only_fields = ('id', 'created_at', 'updated_at', 'neo4j_node_id')


class SecurityControlSerializer(serializers.ModelSerializer):
    class Meta:
        model = SecurityControl
        fields = '__all__'
        read_only_fields = ('id', 'created_at', 'updated_at', 'neo4j_node_id')


class RiskNodeSerializer(serializers.ModelSerializer):
    class Meta:
        model = RiskNode
        fields = '__all__'
        read_only_fields = ('id', 'created_at', 'updated_at', 'neo4j_node_id')


class VulnerabilityDatabaseSerializer(serializers.ModelSerializer):
    class Meta:
        model = VulnerabilityDatabase
        fields = '__all__'
        read_only_fields = ('id', 'created_at', 'updated_at', 'neo4j_node_id')


class SecurityStandardSerializer(serializers.ModelSerializer):
    class Meta:
        model = SecurityStandard
        fields = '__all__'
        read_only_fields = ('id', 'created_at', 'updated_at', 'neo4j_node_id')


class OpenDatasetSourceSerializer(serializers.ModelSerializer):
    class Meta:
        model = OpenDatasetSource
        fields = '__all__'
        read_only_fields = ('id', 'created_at', 'updated_at', 'neo4j_node_id')


class DemoDataProfileSerializer(serializers.ModelSerializer):
    class Meta:
        model = DemoDataProfile
        fields = '__all__'
        read_only_fields = ('id', 'created_at', 'updated_at', 'neo4j_node_id')


class LoadTestScenarioSerializer(serializers.ModelSerializer):
    class Meta:
        model = LoadTestScenario
        fields = '__all__'
        read_only_fields = ('id', 'created_at', 'updated_at', 'neo4j_node_id')


class DatasetIngestionLogSerializer(serializers.ModelSerializer):
    source_name = serializers.CharField(source='source.source_name', read_only=True)
    
    class Meta:
        model = DatasetIngestionLog
        fields = '__all__'
        read_only_fields = ('id', 'started_at', 'completed_at')


# Global Reference Data Serializers
class GlobalVulnerabilityDatabaseSerializer(serializers.ModelSerializer):
    class Meta:
        model = GlobalVulnerabilityDatabase
        fields = '__all__'
        read_only_fields = ('id', 'created_at', 'updated_at', 'neo4j_node_id')


class GlobalSecurityStandardSerializer(serializers.ModelSerializer):
    class Meta:
        model = GlobalSecurityStandard
        fields = '__all__'
        read_only_fields = ('id', 'created_at', 'updated_at', 'neo4j_node_id')


class TenantVulnerabilityMetadataSerializer(serializers.ModelSerializer):
    class Meta:
        model = TenantVulnerabilityMetadata
        fields = '__all__'
        read_only_fields = ('id', 'created_at', 'updated_at')


class TenantSecurityStandardMetadataSerializer(serializers.ModelSerializer):
    class Meta:
        model = TenantSecurityStandardMetadata
        fields = '__all__'
        read_only_fields = ('id', 'created_at', 'updated_at')