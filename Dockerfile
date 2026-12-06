# Review candidate: the strict image scan remains the deployment gate.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS wheels
WORKDIR /build
COPY requirements.txt ./
RUN python -m pip download --only-binary=:all: --dest /wheels -r requirements.txt

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
# Apply available distro security updates; upstream unfixed CVEs may remain.
RUN apt-get update && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt ./
# BuildKit mounts keep wheels out of runtime image layers. Runtime does not use pip.
RUN --mount=type=bind,from=wheels,source=/wheels,target=/wheels,ro \
    python -m pip install --no-cache-dir --no-index --only-binary=:all: --find-links=/wheels -r requirements.txt \
    && python -m pip check \
    && python -m pip uninstall -y setuptools wheel pip \
    && rm -rf /usr/local/lib/python3.13/ensurepip
COPY infrastructure.py privacy.py account_recovery.py server.py launch_config.py moderation.py intelligence.py account_security.py site_pages.py policies.html favicon.svg research.html admin.html index.html archive_seed.json production_snapshot.json ./
RUN mkdir -p /data && chown 10001:10001 /data && chmod 0700 /data
USER 10001:10001
CMD ["python", "server.py"]
