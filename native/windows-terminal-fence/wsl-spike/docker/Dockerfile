# Linux-only half of the WSL design, tested off-WSL: several environments in
# one "distro", each with its own network + mount namespace and its own uid.
# The base is any local Alpine image (Docker Hub was unreachable); the kernel
# is Docker Desktop's, not WSL's. Run with --privileged.
FROM redis:7.2-alpine
RUN for i in 1 2 3 4; do apk add --no-cache iproute2 socat curl python3 util-linux-misc su-exec bash procps tcpdump bind-tools && break; sleep 3; done && command -v python3 tcpdump nsenter su-exec
# Test-only arm64 build of the pinned core (Envara pins only x64 builds):
# mihomo-linux-arm64-v1.19.32.gz sha256 9dd862e28b46ff7d775f169cceebc28deccaa0a9e804237d421cd2571e0caba0
COPY mihomo-linux-arm64-v1.19.32.gz /tmp/
RUN echo "9dd862e28b46ff7d775f169cceebc28deccaa0a9e804237d421cd2571e0caba0  /tmp/mihomo-linux-arm64-v1.19.32.gz" | sha256sum -c - \
 && mkdir -p /opt/envara && gunzip -c /tmp/mihomo-linux-arm64-v1.19.32.gz > /opt/envara/mihomo && chmod 755 /opt/envara/mihomo && rm /tmp/*.gz
ENTRYPOINT []
