# Reproducible container: exact Python patch release, no third-party packages,
# deterministic hashing. The test suite runs during the build, so an image
# that violates any invariant cannot be produced.
FROM python:3.12.8-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=0 \
    PYTHONPATH=/app/src

WORKDIR /app
COPY pyproject.toml ./
COPY config ./config
COPY src ./src
COPY tests ./tests
COPY data/sample ./data/sample

RUN python -m unittest discover -s tests -p "test_*.py"

ENTRYPOINT ["python", "-m", "voiceguard"]
CMD ["run", "--out", "/app/out"]
