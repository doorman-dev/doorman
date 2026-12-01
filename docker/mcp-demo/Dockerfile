FROM python:3.12-slim

WORKDIR /app
RUN pip install --no-cache-dir mcp==2.3.0
COPY server.py ./
USER 65534

CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8000"]
