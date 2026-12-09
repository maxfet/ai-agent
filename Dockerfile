FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY swarm_agent/ ./swarm_agent/

# .env e .ssh vengono montati da GlusterFS a runtime (NON in questa image)
# /app/.env  → /mnt/glusterfs/data/ai-agent/.env   (read-only)
# /app/.ssh  → /mnt/glusterfs/data/ai-agent/.ssh    (read-only)

CMD ["python", "-m", "swarm_agent"]
