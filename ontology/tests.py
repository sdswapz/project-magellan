from uuid import uuid4
from unittest import mock

from django.test import TestCase
from rest_framework.test import APIRequestFactory, force_authenticate

from ontology.embedding_versions import (
    EMBEDDING_VERSION_COMPATIBILITY,
    UnsupportedEmbeddingVersion,
    get_search_bias,
    get_search_versions,
    is_supported,
)
from ontology.graph_service import SecurityGraphService
from ontology.tasks import _determine_backfill_limit, backfill_embeddings

from ontology.views import (
    AnalystOverrideBulkView,
    AnalystOverrideRollbackView,
    AssetViewSet,
    EmbeddingVersionView,
    FindingStatusView,
    RiskGraphView,
)
from ontology.import_service import HermesImportService
from ontology.models import (
    OntologyAsset,
    NormalizationFingerprint,
    ArtifactRef,
)


class _DummyUser:
    """Lightweight user object for authentication in tests"""

    def __init__(self, tenant_id=None, features=None, permissions=None):
        self.id = uuid4()
        self.pk = self.id
        self.tenant_id = tenant_id or uuid4()
        self.features = features or []
        self.permissions = permissions or {}
        self.is_authenticated = True


class AssetViewSetTests(TestCase):
    def setUp(self):
        self.factory = APIRequestFactory()
        self.user = _DummyUser(
            features=['magellan.assets:write', 'magellan.assets:read']
        )

    def test_create_asset_persists_and_calls_graph(self):
        view = AssetViewSet.as_view({'post': 'create'})
        payload = {
            'name': 'Payments API',
            'asset_type': 'service',
            'phase': 'operate',
            'criticality': 4
        }

        with mock.patch('ontology.views.SecurityGraphService') as graph_cls:
            graph_instance = graph_cls.return_value
            graph_instance.upsert_asset.return_value = 'neo4j-node-asset'

            request = self.factory.post('/api/v1/ontology/assets/', payload, format='json')
            force_authenticate(request, user=self.user)
            response = view(request)

        self.assertEqual(response.status_code, 201)
        self.assertEqual(OntologyAsset.objects.count(), 1)
        asset = OntologyAsset.objects.first()
        self.assertEqual(asset.name, 'Payments API')
        self.assertEqual(asset.neo4j_node_id, 'neo4j-node-asset')


class ImportServiceTests(TestCase):
    def setUp(self):
        self.service = HermesImportService()
        self.service.graph = mock.Mock()
        self.service.graph.upsert_asset.return_value = 'neo4j-asset'
        self.service.graph.upsert_finding_with_asset_link.return_value = 'neo4j-finding'
        self.service.graph.upsert_artifact_ref.return_value = 'neo4j-artifact'

    def _finding_payload(self):
        return {
            'external_id': 'codeql:123',
            'title': 'SQL Injection',
            'taxonomy': {'cwe': 'CWE-89'},
            'severity': 'high',
            'status': 'open',
            'asset_ref': {
                'type': 'repository',
                'repo': 'git@example.com/org/repo.git',
                'file': 'src/app.py',
                'line': 42,
            },
            'dedup_key': 'repo|app.py|42|cwe-89',
            'observed_at': '2024-05-05T10:00:00Z'
        }

    def test_duplicate_finding_links_same_as(self):
        tenant_id = uuid4()
        finding = self._finding_payload()

        # First ingestion creates canonical
        result = self.service._process_finding(
            finding,
            control_type='sast',
            tenant_id=str(tenant_id),
            tool='codeql'
        )
        self.assertTrue(result['is_new_canonical'])
        self.assertEqual(NormalizationFingerprint.objects.count(), 1)

        self.service.graph.link_duplicate_findings.reset_mock()

        # Second ingestion should create SAME_AS linkage
        result = self.service._process_finding(
            finding,
            control_type='sast',
            tenant_id=str(tenant_id),
            tool='codeql'
        )
        self.assertFalse(result['is_new_canonical'])
        self.service.graph.link_duplicate_findings.assert_called_once()

    def test_store_evidence_reference_creates_graph_node(self):
        tenant_id = uuid4()
        evidence = {
            'uri': 's3://bucket/evidence.json',
            'sha256': 'abc123',
            'content_type': 'application/json',
            'size': 1024
        }

        self.service._store_evidence_reference(uuid4(), evidence, tenant_id=str(tenant_id))

        artifact = ArtifactRef.objects.get()
        self.assertEqual(artifact.neo4j_node_id, 'neo4j-artifact')
        self.service.graph.link_finding_to_artifact.assert_called_once()


class RiskGraphViewTests(TestCase):
    def setUp(self):
        self.factory = APIRequestFactory()
        self.user = _DummyUser(features=['magellan.risk_graph:read'])

    def test_risk_graph_formats_nodes_and_edges(self):
        view = RiskGraphView.as_view()
        asset_id = str(uuid4())
        control_id = str(uuid4())
        finding_id = str(uuid4())
        threat_id = str(uuid4())

        with mock.patch('ontology.views.SecurityGraphService') as graph_cls:
            graph_instance = graph_cls.return_value
            graph_instance.get_risk_graph.return_value = [
                {
                    'a': {'id': asset_id, 'name': 'API'},
                    'controls': [{'id': control_id, 'name': 'WAF'}],
                    'threats': [{'id': threat_id, 'title': 'SQLi'}],
                    'findings': [{'id': finding_id, 'title': 'SQLi', 'severity': 'high'}],
                }
            ]
            graph_instance.get_tenant_stats.return_value = {'Asset': 1}

            request = self.factory.get('/api/v1/ontology/graph/risk')
            force_authenticate(request, user=self.user)
            response = view(request)

        self.assertEqual(response.status_code, 200)
        node_types = {node['type'] for node in response.data['nodes']}
        self.assertEqual(node_types, {'asset', 'control', 'threat', 'finding'})
        edge_types = {edge['type'] for edge in response.data['edges']}
        self.assertEqual(edge_types, {'PROTECTED_BY', 'EXPOSED_TO', 'AFFECTS'})


class FindingStatusViewTests(TestCase):
    def setUp(self):
        self.factory = APIRequestFactory()
        self.user = _DummyUser(features=['magellan.findings:write'])

    def test_update_status_triggers_recompute(self):
        view = FindingStatusView.as_view()
        finding_id = str(uuid4())
        asset_id = str(uuid4())

        with mock.patch('ontology.views.SecurityGraphService') as graph_cls, \
                mock.patch('ontology.tasks.recompute_risk') as mock_recompute:
            graph_instance = graph_cls.return_value
            session_context = graph_instance.driver.session.return_value
            session_context.__enter__.return_value = mock.Mock()
            graph_instance.get_asset_id_for_finding.return_value = asset_id
            mock_recompute.delay = mock.Mock()

            request = self.factory.patch(
                f'/api/v1/ontology/findings/{finding_id}/status',
                {'status': 'fixed'},
                format='json'
            )
            force_authenticate(request, user=self.user)
            response = view(request, finding_id=finding_id)

        self.assertEqual(response.status_code, 200)
        mock_recompute.delay.assert_called_once()
        args, kwargs = mock_recompute.delay.call_args
        self.assertEqual(kwargs['asset_id'], asset_id)


class EmbeddingVersionMatrixTests(TestCase):
    def test_supported_versions_have_search_sets(self):
        latest = next(iter(EMBEDDING_VERSION_COMPATIBILITY.keys()))
        self.assertTrue(is_supported(latest))
        versions = get_search_versions(latest)
        self.assertIn(latest, versions)

    def test_compatible_versions_included(self):
        latest = next(iter(EMBEDDING_VERSION_COMPATIBILITY.keys()))
        info = EMBEDDING_VERSION_COMPATIBILITY[latest]
        if info.compatible_with:
            versions = get_search_versions(latest)
            for older in info.compatible_with:
                self.assertIn(older, versions)

    def test_unsupported_version_raises(self):
        with self.assertRaises(UnsupportedEmbeddingVersion):
            get_search_versions('unknown-model')

    def test_deprecated_versions_have_negative_bias(self):
        for version, info in EMBEDDING_VERSION_COMPATIBILITY.items():
            if info.deprecated:
                self.assertLess(get_search_bias(version), 0)
                break


class EmbeddingVersionViewTests(TestCase):
    def setUp(self):
        self.factory = APIRequestFactory()
        self.user = _DummyUser(permissions={'role': 'security_admin'})

    def test_lists_deprecated_warnings(self):
        view = EmbeddingVersionView.as_view()
        request = self.factory.get('/api/v1/ontology/search/semantic/versions')
        force_authenticate(request, user=self.user)
        response = view(request)

        self.assertEqual(response.status_code, 200)
        self.assertIn('latest', response.data)
        self.assertIn('versions', response.data)
        self.assertGreater(len(response.data['versions']), 0)
        self.assertIsInstance(response.data['deprecated_warnings'], list)


class BackfillEmbeddingsTaskTests(TestCase):
    @mock.patch('ontology.tasks.EmbeddingBackfillPipeline')
    @mock.patch('ontology.graph_service.SecurityGraphService')
    def test_backfill_executes_pipeline(self, graph_cls, pipeline_cls):
        graph_instance = graph_cls.return_value
        graph_instance.count_embedding_backlog.return_value = 5
        graph_instance.get_findings_missing_embeddings.return_value = [
            {'id': str(uuid4()), 'tenant_id': str(uuid4())}
        ]

        pipeline_instance = pipeline_cls.return_value
        pipeline_instance.process.return_value = {
            'processed': 1,
            'metadata_only': 0,
            'skipped': 0,
            'errors': [],
            'completed_at': '2024-01-01T00:00:00Z',
        }

        result = backfill_embeddings(tenant_id=str(uuid4()))

        self.assertEqual(result['status'], 'completed')
        pipeline_instance.process.assert_called_once()

    @mock.patch('ontology.tasks.EmbeddingBackfillPipeline')
    @mock.patch('ontology.graph_service.SecurityGraphService')
    def test_backfill_partial_failure_marks_status(self, graph_cls, pipeline_cls):
        graph_instance = graph_cls.return_value
        graph_instance.count_embedding_backlog.return_value = 5
        graph_instance.get_findings_missing_embeddings.return_value = [
            {'id': str(uuid4()), 'tenant_id': str(uuid4())},
            {'id': str(uuid4()), 'tenant_id': str(uuid4())},
        ]

        pipeline_instance = pipeline_cls.return_value
        pipeline_instance.process.return_value = {
            'processed': 1,
            'metadata_only': 0,
            'skipped': 0,
            'errors': [{'finding_id': 'oops', 'error': 'boom'}],
            'completed_at': '2024-01-01T00:00:00Z',
        }

        result = backfill_embeddings(tenant_id=str(uuid4()))

        self.assertEqual(result['status'], 'partial_failure')
        self.assertEqual(result['errors'], pipeline_instance.process.return_value['errors'])


class AnalystOverrideBulkViewTests(TestCase):
    def setUp(self):
        self.factory = APIRequestFactory()
        self.user = _DummyUser(permissions={'role': 'security_admin'})

    def test_bulk_override_invokes_graph_service(self):
        view = AnalystOverrideBulkView.as_view()
        payload = {
            'pairs': [{
                'id': 'pair-1',
                'action': 'merge',
                'finding1_id': str(uuid4()),
                'finding2_id': str(uuid4()),
            }]
        }

        with mock.patch('ontology.views.SecurityGraphService') as graph_cls:
            graph_instance = graph_cls.return_value
            graph_instance.create_analyst_decision.return_value = uuid4()

            request = self.factory.post(
                '/api/v1/ontology/analyst/override/bulk',
                payload,
                format='json'
            )
            force_authenticate(request, user=self.user)
            response = view(request)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data['processed'], 1)
        graph_instance.create_analyst_decision.assert_called_once()


class AnalystOverrideRollbackViewTests(TestCase):
    def setUp(self):
        self.factory = APIRequestFactory()
        self.user = _DummyUser(permissions={'role': 'security_admin'})

    def test_rollback_success(self):
        view = AnalystOverrideRollbackView.as_view()
        decision_id = uuid4()

        with mock.patch('ontology.views.SecurityGraphService') as graph_cls:
            graph_instance = graph_cls.return_value
            graph_instance.rollback_analyst_decision.return_value = {
                'rollback_id': str(uuid4()),
                'action': 'split',
                'finding1_id': str(uuid4()),
                'finding2_id': str(uuid4()),
            }

            request = self.factory.post(
                f'/api/v1/ontology/analyst/override/{decision_id}/rollback',
                {},
                format='json'
            )
            force_authenticate(request, user=self.user)
            response = view(request, decision_id=decision_id)

        self.assertEqual(response.status_code, 200)
        graph_instance.rollback_analyst_decision.assert_called_once()

    def test_rollback_not_found(self):
        view = AnalystOverrideRollbackView.as_view()
        decision_id = uuid4()

        with mock.patch('ontology.views.SecurityGraphService') as graph_cls:
            graph_instance = graph_cls.return_value
            graph_instance.rollback_analyst_decision.side_effect = ValueError('not found')

            request = self.factory.post(
                f'/api/v1/ontology/analyst/override/{decision_id}/rollback',
                {},
                format='json'
            )
            force_authenticate(request, user=self.user)
            response = view(request, decision_id=decision_id)

        self.assertEqual(response.status_code, 404)


class CorroborationLogicTests(TestCase):
    def test_none_values_do_not_corroborate(self):
        candidate_a = {
            'finding_location': {'file': None, 'endpoint': None},
            'asset_metadata': {'package': None},
        }
        candidate_b = {'file': None, 'endpoint': None, 'package': None}
        self.assertFalse(SecurityGraphService._has_corroboration(candidate_a, candidate_b))

    def test_matching_fields_corroborate(self):
        candidate_a = {'finding_location': {'file': 'src/api.py'}, 'asset_metadata': {}}
        candidate_b = {'file': 'src/api.py'}
        self.assertTrue(SecurityGraphService._has_corroboration(candidate_a, candidate_b))


class BackfillLimitTests(TestCase):
    def test_force_limit_overrides(self):
        self.assertEqual(_determine_backfill_limit(10_000, force_limit=42), 42)

    def test_backlog_tiers(self):
        self.assertEqual(_determine_backfill_limit(0, None), 0)
        self.assertEqual(_determine_backfill_limit(5_000, None), 1_000)
        self.assertEqual(_determine_backfill_limit(20_000, None), 500)
        self.assertEqual(_determine_backfill_limit(200_000, None), 100)
