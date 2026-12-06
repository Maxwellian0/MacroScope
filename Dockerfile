# Review candidate: the strict image scan remains the deployment gate.
FROM python:3.13.18-alpine3.24@sha256:bbc0290146ebe0a8b9a8ed07d3f2c7bdeb4d917fc93300a4e47490c8b5a11b48 AS wheels
WORKDIR /build
COPY requirements.txt ./
RUN python -m pip download --only-binary=:all: --dest /wheels -r requirements.txt

FROM python:3.13.18-alpine3.24@sha256:bbc0290146ebe0a8b9a8ed07d3f2c7bdeb4d917fc93300a4e47490c8b5a11b48
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
# Alpine candidate: apply signed stable-branch package updates.
# No vulnerability exclusions; final image must pass the same strict scan.
RUN apk upgrade --no-cache
COPY requirements.txt ./
# BuildKit mounts keep wheels out of runtime image layers. Runtime does not use pip.
RUN --mount=type=bind,from=wheels,source=/wheels,target=/wheels,ro \
    python -m pip install --no-cache-dir --no-index --only-binary=:all: --find-links=/wheels -r requirements.txt \
    && python -m pip check \
    && python -m pip uninstall -y setuptools wheel pip \
    && rm -rf /usr/local/lib/python3.13/ensurepip
COPY volume_startup.py security_review.py infrastructure.py privacy.py account_recovery.py server.py launch_config.py moderation.py intelligence.py account_security.py site_pages.py policies.html favicon.svg research.html admin.html index.html archive_seed.json production_snapshot.json ./
RUN mkdir -p /data && chown 10001:10001 /data && chmod 0700 /data
USER 10001:10001
CMD ["python", "volume_startup.py"]
