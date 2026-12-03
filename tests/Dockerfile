FROM debian:13-slim
ENV LANG=C.UTF-8 LC_ALL=C.UTF-8 PYTHONDONTWRITEBYTECODE=1
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unzip python3 python3-yaml python3-venv systemd nginx nftables openssl iproute2 && rm -rf /var/lib/apt/lists/*
WORKDIR /work
CMD ["sleep", "infinity"]
