FROM python:3.13-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY server.py launch_config.py moderation.py intelligence.py research.html admin.html index.html archive_seed.json production_snapshot.json ./
CMD ["python", "server.py"]
