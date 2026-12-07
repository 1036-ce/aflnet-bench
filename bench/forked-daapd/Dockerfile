FROM ubuntu:24.04@sha256:261d8cb462e9e7dba34577fd5e443220b1d9cc650157958bbab4523a5c5124e2

ARG DEBIAN_FRONTEND=noninteractive
WORKDIR /opt/aflnet
COPY bench/forked-daapd/apt-packages.lock /tmp/aflnet-apt-packages.lock
RUN apt-get update && \
    apt-get install -y --no-install-recommends $(cat /tmp/aflnet-apt-packages.lock) && \
    rm -rf /var/lib/apt/lists/*

COPY Makefile ./
COPY *.c *.h ./
COPY llvm_mode/ llvm_mode/
RUN AFL_CC=gcc-13 make -j2 CC=gcc-13 all && \
    make -C llvm_mode CC=clang-18 CXX=clang++-18 LLVM_CONFIG=llvm-config-18 all

COPY bench/__init__.py bench/__init__.py
COPY bench/common/ bench/common/
COPY bench/forked-daapd/ bench/forked-daapd/
RUN mkdir -p /opt/aflnet-state && \
    (id ubuntu || useradd -m -u 1100 ubuntu) && \
    usermod -d /opt/aflnet-state/ftpshare -p "$(openssl passwd -6 -salt aflnet ubuntu)" ubuntu && \
    useradd -M -d /opt/aflnet-state/ftpshare -p "$(openssl passwd -6 -salt aflnet fuzzing)" fuzzing && \
    (id ftp || useradd -M -d /opt/aflnet-state/ftpshare ftp)
RUN python3 -m bench.common.build_target forked-daapd && \
    python3 -m bench.common.provenance forked-daapd /opt/aflnet-metadata/build.json

ARG AFLNET_CONTEXT_SHA256
LABEL org.aflnet.context-sha256=${AFLNET_CONTEXT_SHA256}
ENV PATH="/opt/aflnet:${PATH}" \
    AFL_PATH="/opt/aflnet" \
    PYTHONPATH="/opt/aflnet" \
    LANG="C.UTF-8"
