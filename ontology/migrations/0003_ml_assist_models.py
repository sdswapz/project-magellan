# Generated migration for ML-Assist models
# Reference: ML-Assist Plan Week 1

from django.db import migrations, models
import uuid


class Migration(migrations.Migration):

    dependencies = [
        ('ontology', '0001_initial'),
    ]

    operations = [
        # CanonicalIssue model
        migrations.CreateModel(
            name='CanonicalIssue',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('tenant_id', models.UUIDField(db_index=True)),
                ('cluster_id', models.UUIDField(db_index=True, help_text='From PIONEER FindingCluster')),
                ('primary_taxonomy', models.JSONField(help_text='Primary CWE/CVE from cluster')),
                ('members_count', models.IntegerField(default=0, help_text='Number of findings in cluster')),
                ('last_seen_at', models.DateTimeField(help_text='Most recent finding in cluster')),
                ('severity_distribution', models.JSONField(default=dict)),
                ('tool_distribution', models.JSONField(default=dict)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('updated_at', models.DateTimeField(auto_now=True)),
            ],
            options={
                'unique_together': {('tenant_id', 'cluster_id')},
            },
        ),
        
        # ControlEvent model
        migrations.CreateModel(
            name='ControlEvent',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('tenant_id', models.UUIDField(db_index=True)),
                ('control_id', models.UUIDField(db_index=True)),
                ('asset_id', models.UUIDField(db_index=True)),
                ('event_type', models.CharField(max_length=32, choices=[
                    ('deployed', 'Control Deployed'),
                    ('removed', 'Control Removed'),
                    ('updated', 'Control Updated')
                ])),
                ('deployed_at', models.DateTimeField(help_text='When control was deployed')),
                ('source', models.CharField(max_length=64, choices=[
                    ('manual', 'Manual Deployment'),
                    ('workflow', 'Automated Workflow'),
                    ('recommendation', 'From ML Recommendation')
                ], default='manual')),
                ('metadata', models.JSONField(default=dict)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
            ],
            options={
                'ordering': ['-deployed_at'],
            },
        ),
        
        # FindingLifecycle model
        migrations.CreateModel(
            name='FindingLifecycle',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('finding_id', models.UUIDField(db_index=True)),
                ('tenant_id', models.UUIDField(db_index=True)),
                ('cluster_id', models.UUIDField(blank=True, null=True)),
                ('status', models.CharField(max_length=32, choices=[
                    ('open', 'Open'),
                    ('fixed', 'Fixed'),
                    ('false_positive', 'False Positive'),
                    ('accepted_risk', 'Accepted Risk'),
                    ('reopened', 'Reopened')
                ])),
                ('severity', models.CharField(max_length=16)),
                ('changed_at', models.DateTimeField(db_index=True)),
                ('reason', models.TextField(blank=True)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
            ],
            options={
                'ordering': ['-changed_at'],
            },
        ),
        
        # RecommendationFeedback model
        migrations.CreateModel(
            name='RecommendationFeedback',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('tenant_id', models.UUIDField(db_index=True)),
                ('asset_id', models.UUIDField(db_index=True)),
                ('control_id', models.UUIDField(db_index=True)),
                ('cluster_id', models.UUIDField(blank=True, null=True)),
                ('action', models.CharField(max_length=16, choices=[
                    ('accepted', 'Accepted'),
                    ('rejected', 'Rejected'),
                    ('deferred', 'Deferred')
                ])),
                ('score', models.FloatField(help_text='Recommendation score (0-1)')),
                ('explain', models.JSONField(help_text='Explanation trail')),
                ('view', models.CharField(max_length=32, blank=True)),
                ('framework', models.CharField(max_length=32, blank=True)),
                ('outcome_risk_delta', models.FloatField(blank=True, null=True)),
                ('outcome_measured_at', models.DateTimeField(blank=True, null=True)),
                ('user_id', models.UUIDField(help_text='User who provided feedback')),
                ('user_email', models.EmailField()),
                ('created_at', models.DateTimeField(auto_now_add=True)),
            ],
            options={
                'ordering': ['-created_at'],
            },
        ),
        
        # Indexes
        migrations.AddIndex(
            model_name='canonicalissue',
            index=models.Index(fields=['tenant_id', 'last_seen_at'], name='canonical_issue_tenant_seen'),
        ),
        migrations.AddIndex(
            model_name='controlevent',
            index=models.Index(fields=['tenant_id', 'control_id', 'deployed_at'], name='control_event_lookup'),
        ),
        migrations.AddIndex(
            model_name='controlevent',
            index=models.Index(fields=['asset_id', 'deployed_at'], name='control_event_asset'),
        ),
        migrations.AddIndex(
            model_name='findinglifecycle',
            index=models.Index(fields=['finding_id', 'changed_at'], name='finding_lifecycle_lookup'),
        ),
        migrations.AddIndex(
            model_name='findinglifecycle',
            index=models.Index(fields=['tenant_id', 'status', 'changed_at'], name='finding_lifecycle_status'),
        ),
        migrations.AddIndex(
            model_name='recommendationfeedback',
            index=models.Index(fields=['tenant_id', 'action', 'created_at'], name='reco_feedback_action'),
        ),
        migrations.AddIndex(
            model_name='recommendationfeedback',
            index=models.Index(fields=['control_id', 'action'], name='reco_feedback_control'),
        ),
    ]

