# Sandbox test lab for NetWatch IDS (developer verification tool, NOT part of
# the NetWatch IDS system and NOT a replacement for the VirtualBox lab).
# Same OS as the IDS VM (Ubuntu 24.04) and the same attack tools as Kali.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive TZ=Asia/Kolkata
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      python3 python3-venv iproute2 iputils-ping iputils-arping tcpdump \
      nmap dsniff curl netcat-openbsd procps tzdata ca-certificates \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir -r /tmp/requirements.txt
