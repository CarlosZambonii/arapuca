# syntax=docker/dockerfile:1
#
# Arapuca honeypot image.
#
# Ubuntu 24.04 is the only supported base, in the builder and at runtime, and
# it is what the VPS runs. libssh 0.10.6 comes from it.
#
# Both stages pin the multi-architecture index by digest, read from Docker
# Hub on 8 December 2026, so a rebuild gets the same base until the digest is
# changed on purpose. Dependabot proposes the new digest each week, as one
# reviewable pull request; the tag stays beside it so a reader knows the
# release.
#
# The runtime stage carries no compiler, no package manager cache and no
# shell: the last layer removes sh, bash and dash. A honeypot is a machine
# attackers reach on purpose, so the blast radius of a hypothetical escape is
# worth minimising even though nothing attacker supplied is ever executed.

# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS build

ENV DEBIAN_FRONTEND=noninteractive

# The build packages come from the one list CI installs from as well.
COPY scripts/build-deps.txt /tmp/build-deps.txt
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates git $(grep -v '^#' /tmp/build-deps.txt) \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# Dependency declarations first, so a source change does not refetch the
# pinned header only libraries on every build.
COPY CMakeLists.txt CMakePresets.json ./
COPY cmake/ cmake/

# Then the sources.
COPY include/ include/
COPY src/ src/

RUN cmake -S . -B build \
        -G Ninja \
        -DCMAKE_BUILD_TYPE=RelWithDebInfo \
        -DARAPUCA_BUILD_TESTS=OFF \
    && cmake --build build --target arapucad \
    && strip build/src/arapucad

# ---------------------------------------------------------------------------
# Runtime
# ---------------------------------------------------------------------------
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS runtime

ENV DEBIAN_FRONTEND=noninteractive

# Runtime libraries only. No -dev, no compiler, no package lists left behind.
# The upgrade takes the security fixes Ubuntu published after the pinned
# base was built: the digest fixes the release, not its patch level, and
# the image scan fails on a fixable high finding (glibc, 9 December 2026).
# The versions are pinned to the noble archive as of December 2026, so a
# rebuild installs the same libraries the image was tested with. A security
# update supersedes a pinned version and fails the build until the pin
# moves; .github/workflows/deps-check.yml fails first, with the package
# named. libcurl4 is the old name: noble ships it as libcurl4t64, which is
# what the pin names.
# login and passwd come with the base, not from this list, and are pinned
# anyway: the build cache kept an upgrade layer from before the shadow-utils
# fix (CVE-2026-150246, 17 December 2026), so the scan failed on a version the
# upgrade line would have replaced. A pinned version is in the text of the
# layer, and moving it rebuilds the layer.
RUN apt-get update && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends \
        ca-certificates=20261130ubuntu0.24.04.1 \
        libcurl4t64=8.5.0-2ubuntu10.17 \
        libmaxminddb0=1.9.1-1build1 \
        libssh-4=0.10.6-2ubuntu0.6 \
        libyaml-cpp0.8=0.8.0+dfsg-6build1 \
        login=1:4.13+dfsg1-4ubuntu3.4 \
        passwd=1:4.13+dfsg1-4ubuntu3.4 \
    && rm -rf /var/lib/apt/lists/*

# A fixed, unprivileged uid. The honeypot listens on high ports inside the
# container and the host maps 22 and 80 onto them, so nothing here ever needs
# a privileged port or root. Safety invariant S5.
RUN groupadd --gid 10001 arapuca \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin arapuca

COPY --from=build /src/build/src/arapucad /usr/local/bin/arapucad
COPY config/ /etc/arapuca/

# Writable state. The root filesystem is mounted read only by the compose
# file, so these are the only paths that can be written, and they are volumes.
RUN mkdir -p /var/lib/arapuca/state /var/lib/arapuca/quarantine /var/lib/arapuca/geoip /var/log/arapuca \
    && chown -R 10001:10001 /var/lib/arapuca /var/log/arapuca

# The last RUN: it removes the shells it runs in. Nothing at runtime needs
# one: the entrypoint and the health check are exec form, the daemon never
# starts a process (S1), and the deploy's only look inside the container is
# findmnt, called directly. An escape that reaches the filesystem finds no
# interpreter to hand a command to.
RUN rm -f /bin/sh /bin/bash /bin/dash /bin/rbash \
          /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash

USER 10001:10001
WORKDIR /var/lib/arapuca

EXPOSE 2222 2323 8080

# Healthy means writing events, not merely running: the daemon logs a
# heartbeat every 30 seconds, so a log older than two minutes is a hung
# writer or a full disk. Compose on the VPS uses the same check.
# The daemon checks its own event log: no shell and no find are needed, so
# the check does not depend on the base image carrying them. The same
# command is the Compose health check.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["/usr/local/bin/arapucad", "--health-check", "--config", "/etc/arapuca/arapuca.yaml"]

# No shell form, so the daemon is pid 1 and receives SIGTERM directly rather
# than through a shell that would swallow it.
ENTRYPOINT ["/usr/local/bin/arapucad"]
CMD ["--config", "/etc/arapuca/arapuca.yaml"]
