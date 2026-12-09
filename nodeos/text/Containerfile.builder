# The image tools. Same base digest as the Containerfile; the packages are
# held to packages/tools.lock (scripts/apt-lock.sh).
FROM docker.io/library/debian:trixie@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2
ENV DEBIAN_FRONTEND=noninteractive
COPY scripts/apt-lock.sh packages/tools.lock /var/lib/darkbloom-lock/
RUN sh /var/lib/darkbloom-lock/apt-lock.sh pin /var/lib/darkbloom-lock/tools.lock \
 && apt-get update \
 && apt-get install -y --no-install-recommends erofs-utils cryptsetup-bin busybox-static \
      kmod cpio gzip xz-utils zstd systemd-ukify systemd-boot-efi python3-pefile python3-zstandard \
 && apt-get clean && rm -rf /var/lib/apt/lists/* \
 && sh /var/lib/darkbloom-lock/apt-lock.sh check /var/lib/darkbloom-lock/tools.lock
