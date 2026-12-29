# A real traffic lab: a web server logs requests, a client fires benign + malicious traffic, and
# webids scans the resulting access log. Self-contained; standard library only.
FROM python:3.13-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir .

COPY lab/server.py lab/client.py /lab/
COPY lab/run_lab.sh /usr/local/bin/run_lab.sh
RUN chmod +x /usr/local/bin/run_lab.sh

WORKDIR /work
CMD ["/usr/local/bin/run_lab.sh"]
