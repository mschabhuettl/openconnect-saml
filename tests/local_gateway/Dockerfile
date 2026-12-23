# A local test gateway: ocserv, openconnect and ocproxy in one container.
ARG BASE=public.ecr.aws/docker/library/debian:13-slim
FROM ${BASE}
RUN apt-get update -qq && apt-get install -y -qq ocserv openconnect ocproxy openssl iptables \
    iproute2 procps dnsmasq-base python3-pytest python3-attr python3-colorama python3-keyring \
    python3-lxml python3-prompt-toolkit python3-requests python3-socks python3-structlog \
    python3-toml python3-xdg >/dev/null
RUN useradd -m vpn \
    && openssl req -x509 -newkey rsa:2048 -nodes -keyout /key.pem -out /cert.pem -days 3650 \
       -subj /CN=localhost 2>/dev/null \
    && printf 'pw\npw\n' | ocpasswd -c /passwords test
# The program is mounted at /src, not installed. It reads its version from here.
RUN mkdir /usr/lib/python3/dist-packages/openconnect_saml-0.dist-info \
    && printf 'Metadata-Version: 2.1\nName: openconnect-saml\nVersion: 0\nSummary: test\n' \
       > /usr/lib/python3/dist-packages/openconnect_saml-0.dist-info/METADATA
CMD ["python3", "-m", "pytest", "-v", "-p", "no:cacheprovider", "/src/tests/local_gateway"]
