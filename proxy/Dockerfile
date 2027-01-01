FROM python:3.12-slim

LABEL org.opencontainers.image.title="BastionRail AI Firewall Proxy"
LABEL org.opencontainers.image.source="https://github.com/sambelinkentang/bastionrail"

WORKDIR /app
COPY sandbox/ ./sandbox/
COPY proxy/ ./proxy/

# Optional: install onnxruntime & transformers if deploying with an ONNX INT8 CPU guardrail model
# RUN pip install --no-cache-dir onnxruntime transformers numpy

ENV PYTHONUNBUFFERED=1
EXPOSE 8080

CMD ["python3", "-m", "proxy.server", "--host", "0.0.0.0", "--port", "8080"]
