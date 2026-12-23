FROM python:3.12-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends nftables iptables iproute2 curl openssl dnsutils procps >/dev/null && pip install -q cryptography aioquic
