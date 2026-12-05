FROM python:3.13-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY server.py launch_config.py security.py index.html archive_seed.json production_snapshot.json ./
CMD ["python", "server.py"]
