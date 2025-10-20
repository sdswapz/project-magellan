"""Django settings for magellan_service project"""

from pathlib import Path
from decouple import config as env

BASE_DIR = Path(__file__).resolve().parent.parent

# Security
SECRET_KEY = env('SECRET_KEY', default='django-insecure-dev-key-change-in-production')
DEBUG = env('DEBUG', default=True, cast=bool)
ALLOWED_HOSTS = env('ALLOWED_HOSTS', default='localhost,magellan,127.0.0.1').split(',')

# Application definition
INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'rest_framework',
    'drf_spectacular',
    'ontology',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

ROOT_URLCONF = 'magellan_service.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

WSGI_APPLICATION = 'magellan_service.wsgi.application'

# Database (SQLite for dev, PostgreSQL for prod)
DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': BASE_DIR / 'db.sqlite3',
    }
}

# Internationalization
LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'UTC'
USE_I18N = True
USE_TZ = True

# Static files
STATIC_URL = 'static/'
STATIC_ROOT = BASE_DIR / 'staticfiles'

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

# DRF Configuration
RATE_LIMIT_IMPORT = env('RATE_LIMIT_IMPORT', default='10/m')
RATE_LIMIT_RECOMPUTE = env('RATE_LIMIT_RECOMPUTE', default='5/m')

REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': [
        'ontology.authentication.AegisJWTAuthentication',
    ],
    'DEFAULT_PERMISSION_CLASSES': [
        'rest_framework.permissions.IsAuthenticated',
    ],
    'DEFAULT_THROTTLE_CLASSES': [
        'rest_framework.throttling.ScopedRateThrottle',
    ],
    'DEFAULT_THROTTLE_RATES': {
        'magellan_import': RATE_LIMIT_IMPORT,
        'magellan_recompute': RATE_LIMIT_RECOMPUTE,
        'magellan_assets': '120/min',
        'magellan_controls': '120/min',
        'magellan_risks': '60/min',
        'magellan_risk_graph': '60/min',
        'magellan_findings': '120/min',
    },
    'DEFAULT_SCHEMA_CLASS': 'drf_spectacular.openapi.AutoSchema',
    'DEFAULT_PAGINATION_CLASS': 'rest_framework.pagination.PageNumberPagination',
    'PAGE_SIZE': 50,
}

# OpenAPI / Swagger
SPECTACULAR_SETTINGS = {
    'TITLE': 'Magellan Ontology API',
    'DESCRIPTION': 'Security ontology and SDLC risk graph system',
    'VERSION': '1.0.0',
    'SERVE_INCLUDE_SCHEMA': False,
    'TAGS': [
        {'name': 'Magellan / Import', 'description': 'Finding import from security tools'},
        {'name': 'Magellan / Assets', 'description': 'Asset management'},
        {'name': 'Magellan / Findings', 'description': 'Finding queries'},
        {'name': 'Magellan / Risk', 'description': 'Risk graph and calculations'},
        {'name': 'Magellan / Controls', 'description': 'Security controls'},
        {'name': 'Magellan / Ontology Views', 'description': 'Ontology view types (Pre-Production, Production, Post-Incident, Compliance, Custom)'},
        {'name': 'Magellan / Health', 'description': 'Health checks and system status'},
    ],
    'COMPONENT_SPLIT_REQUEST': True,
    'SCHEMA_PATH_PREFIX': r'/api/v1/ontology',
}

# Neo4j Configuration
NEO4J_URI = env('NEO4J_URI', default='bolt://localhost:7687')
NEO4J_USER = env('NEO4J_USER', default='neo4j')
NEO4J_PASSWORD = env('NEO4J_PASSWORD', default='password')
APOC_CONFIG = env('APOC_CONFIG', default='True', cast=bool)

# Aegis Integration (JWKS-based authentication)
AEGIS_API_URL = env('AEGIS_API_URL', default='http://localhost:8010')
AEGIS_SERVICE_SECRET = env('AEGIS_SERVICE_SECRET', default='change-me-in-production')
AEGIS_JWT_AUDIENCE = env('AEGIS_JWT_AUDIENCE', default='project-aegis-clients')
AEGIS_JWT_SECRET = env('AEGIS_JWT_SECRET', default='change-me')
AEGIS_JWT_ISSUER = env('AEGIS_JWT_ISSUER', default='project-aegis')

# Hermes Integration
HERMES_API_URL = env('HERMES_API_URL', default='http://localhost:8001')

# Celery Configuration
CELERY_BROKER_URL = env('CELERY_BROKER_URL', default='redis://localhost:6379/2')
CELERY_RESULT_BACKEND = env('CELERY_RESULT_BACKEND', default='redis://localhost:6379/2')
CELERY_TASK_ALWAYS_EAGER = False
CELERY_TASK_TRACK_STARTED = True

# Evidence Storage
EVIDENCE_BUCKET = env('EVIDENCE_BUCKET', default='s3://magellan-evidence')

# Data Retention
RETENTION_ARTIFACT_DAYS = env('RETENTION_ARTIFACT_DAYS', default='365', cast=int)
RETENTION_OBSERVATION_DAYS = env('RETENTION_OBSERVATION_DAYS', default='180', cast=int)

# Logging
LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'verbose': {
            'format': '{levelname} {asctime} {module} {message}',
            'style': '{',
        },
    },
    'handlers': {
        'console': {
            'class': 'logging.StreamHandler',
            'formatter': 'verbose',
        },
    },
    'root': {
        'handlers': ['console'],
        'level': env('LOG_LEVEL', default='INFO'),
    },
    'loggers': {
        'ontology': {
            'handlers': ['console'],
            'level': 'DEBUG',
            'propagate': False,
        },
    },
}
