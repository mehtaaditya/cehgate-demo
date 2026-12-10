FROM python:3.12-slim-bookworm AS base
WORKDIR /opt/gate
COPY pyproject.toml ./
COPY cehgate/ cehgate/
RUN pip install --no-cache-dir . && useradd --create-home --uid 10001 gate

FROM base AS dashboard
RUN install -d -o gate -g gate /data
COPY dashboard/config.json /etc/cehgate/config.json
USER gate
ENTRYPOINT ["cehgate-dashboard","--config","/etc/cehgate/config.json"]
CMD ["serve"]

FROM base AS cli
RUN apt-get update && apt-get install -y --no-install-recommends git curl ca-certificates && rm -rf /var/lib/apt/lists/*
COPY scripts/install-tools.sh /opt/gate/scripts/install-tools.sh
RUN pip install --no-cache-dir semgrep==1.188.0 && bash scripts/install-tools.sh /usr/local/bin
ENV HOME=/home/gate
USER gate
WORKDIR /work
ENTRYPOINT ["cehgate"]
CMD ["--help"]
