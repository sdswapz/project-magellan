# Project Magellan - Knowledge Graph Service
FROM python:3.9-slim

# Set environment variables
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Set work directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    postgresql-client \
    libpq-dev \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements and install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn

# Copy project files
COPY . .

# Create staticfiles directory
RUN mkdir -p staticfiles

# Run migrations and collect static files (override in deployment)
RUN python manage.py collectstatic --noinput || true

# Expose port
EXPOSE 8002

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD curl -f http://localhost:8002/api/v1/ontology/health || exit 1

# Default command
CMD ["gunicorn", "magellan_service.wsgi:application", "--bind", "0.0.0.0:8002", "--workers", "4", "--timeout", "120"]

