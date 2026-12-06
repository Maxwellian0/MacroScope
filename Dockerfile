FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY requirements.txt ./
RUN pip install --no-cache-dir --only-binary=:all: -r requirements.txt
COPY privacy.py account_recovery.py server.py launch_config.py moderation.py intelligence.py account_security.py site_pages.py policies.html favicon.svg research.html admin.html index.html archive_seed.json production_snapshot.json ./
CMD ["python", "server.py"]
