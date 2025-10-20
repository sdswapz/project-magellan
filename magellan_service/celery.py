"""
Celery configuration for Magellan
"""
import os
from celery import Celery

# Set Django settings module
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'magellan_service.settings')

app = Celery('magellan')

# Load config from Django settings
app.config_from_object('django.conf:settings', namespace='CELERY')

# Auto-discover tasks from installed apps
app.autodiscover_tasks()

# Configure task routes
app.conf.task_routes = {
    'ontology.tasks.ingest_normalized_payload': {'queue': 'import'},
    'ontology.tasks.recompute_control_effectiveness': {'queue': 'compute'},
    'ontology.tasks.recompute_risk': {'queue': 'compute'},
    'ontology.tasks.backfill_phase_links': {'queue': 'maintenance'},
}

# Retry configuration
app.conf.task_acks_late = True
app.conf.task_reject_on_worker_lost = True
app.conf.worker_prefetch_multiplier = 1

@app.task(bind=True)
def debug_task(self):
    print(f'Request: {self.request!r}')

