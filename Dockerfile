FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

COPY aegis ./aegis
COPY knowledge ./knowledge

# Executa como usuário sem privilégios de root (menor privilégio)
RUN useradd --create-home --shell /bin/bash aegisuser && \
    mkdir -p /app/data && \
    chown -R aegisuser:aegisuser /app
USER aegisuser

EXPOSE 8787

CMD ["python", "-m", "aegis.main"]
