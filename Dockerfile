# The webids tool image: a small, non-root container that scans an access log.
FROM python:3.13-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir ".[measure]" \
    && useradd --system --no-create-home --uid 10001 webids

ENV MPLCONFIGDIR=/tmp/matplotlib

USER 10001
WORKDIR /work
ENTRYPOINT ["webids"]
CMD ["--help"]
