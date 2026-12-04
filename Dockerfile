FROM python:3.14.6-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1
COPY src/ src/
COPY tests/ tests/
USER 65532:65532
ENTRYPOINT ["python", "-m", "src"]
