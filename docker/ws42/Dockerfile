FROM --platform=linux/amd64 ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    build-essential cmake ninja-build git pkg-config \
    python3 python3-pip flex bison \
    libglib2.0-dev libgcrypt20-dev libpcap-dev \
    libspeexdsp-dev libc-ares-dev libpcre2-dev \
    libxml2-dev libnghttp2-dev liblz4-dev \
    libsnappy-dev libzstd-dev libbrotli-dev \
    libminizip-dev libgnutls28-dev libxxhash-dev \
    qt6-base-dev qt6-base-dev-tools \
    qt6-tools-dev qt6-tools-dev-tools \
    qt6-l10n-tools qt6-multimedia-dev \
    qt6-5compat-dev libqt6core5compat6-dev \
    libgl1-mesa-dev libcairo2-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

RUN git clone --depth 1 --branch v4.2.14 \
    https://gitlab.com/wireshark/wireshark.git wireshark-source

COPY src/ /build/wireshark-source/plugins/epan/packetreporterpro/

WORKDIR /build/wireshark-source/build
RUN cmake \
    -DCUSTOM_PLUGIN_SRC_DIR=plugins/epan/packetreporterpro \
    -DENABLE_WERROR=OFF \
    -DENABLE_LUA=OFF \
    -DENABLE_NETLINK=OFF \
    -DENABLE_SBC=OFF \
    -DENABLE_SPANDSP=OFF \
    -DENABLE_BCG729=OFF \
    -DENABLE_AMRNB=OFF \
    -DENABLE_AMRWB=OFF \
    -DENABLE_ILBC=OFF \
    -DENABLE_OPUS=OFF \
    -DENABLE_SINSP=OFF \
    -DBUILD_wireshark=OFF \
    -DUSE_qt6=ON \
    -G Ninja \
    ..

RUN ninja -j2 packetreporterpro

RUN mkdir -p /output && \
    find /build/wireshark-source/build -name "packetreporterpro.so" \
        -exec cp {} /output/ \; && \
    strip /output/packetreporterpro.so && \
    ls -la /output/packetreporterpro.so
