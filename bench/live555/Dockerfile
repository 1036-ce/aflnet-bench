FROM ubuntu:24.04@sha256:261d8cb462e9e7dba34577fd5e443220b1d9cc650157958bbab4523a5c5124e2

ARG DEBIAN_FRONTEND=noninteractive
WORKDIR /opt/aflnet
COPY bench/live555/apt-packages.lock /tmp/aflnet-apt-packages.lock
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
COPY bench/live555/ bench/live555/
RUN python3 bench/live555/scripts/build.py --output /opt/live555-builds --aflnet-bin /opt/aflnet && \
    python3 -m bench.common.provenance live555 /opt/aflnet-metadata/build.json

ARG AFLNET_CONTEXT_SHA256
LABEL org.aflnet.context-sha256=${AFLNET_CONTEXT_SHA256}
ENV PATH="/opt/aflnet:${PATH}" \
    AFL_PATH="/opt/aflnet" \
    PYTHONPATH="/opt/aflnet" \
    LANG="C.UTF-8"
