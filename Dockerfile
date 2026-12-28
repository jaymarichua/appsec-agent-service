FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . .
RUN pip install --no-cache-dir .

ENV PORT=7860
EXPOSE 7860
USER 1000
CMD ["python", "-m", "appsec_agent_service.hosted"]
