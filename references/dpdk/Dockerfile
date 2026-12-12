FROM debian:bookworm-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3
RUN rm /etc/apt/sources.list.d/debian.sources \
    && printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261031T000000Z bookworm main\ndeb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261031T000000Z bookworm-updates main\ndeb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/20261031T000000Z bookworm-security main\n' > /etc/apt/sources.list \
    && apt-get -o APT::Update::Error-Mode=any -o Acquire::Retries=2 update \
    && apt-get -o Acquire::Retries=2 install -y --no-install-recommends build-essential meson ninja-build pkg-config python3-pyelftools libnuma-dev libpcap-dev libsystemd-dev \
    && dpkg-query -W > /opt/toolchain.txt \
    && sha256sum /var/lib/apt/lists/*InRelease > /opt/apt-release-sha256.txt \
    && rm -rf /var/lib/apt/lists/*
COPY dpdk.tar.xz /tmp/dpdk.tar.xz
RUN echo 'f3dbfac841b2db8e53a97d68a5e14ebc943327a955f0afb97f8c14f544fbc4aa  /tmp/dpdk.tar.xz' | sha256sum -c - \
    && tar -xf /tmp/dpdk.tar.xz -C /opt \
    && rm /tmp/dpdk.tar.xz
WORKDIR /opt/dpdk-stable-24.11.8
RUN meson setup build -Dplatform=generic -Dbuildtype=release -Dtests=false \
    -Denable_apps=test-pmd -Denable_drivers=net/pcap,net/ring,mempool/ring \
    && ninja -C build -j4
RUN meson install -C build && ldconfig
