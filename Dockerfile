# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

# `docker build --target test .` runs the suite in this image, then the same
# suite built with ThreadSanitizer (tests/tsan.sh). TSAN=required (CI) fails
# the build where TSan cannot run; the default skips it out loud.
FROM debian:bookworm AS test
ARG TSAN=auto
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake pkg-config libssl-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY CMakeLists.txt VERSION ./
COPY cmake cmake
COPY include include
COPY src src
COPY tests tests
RUN cmake -S . -B /tmp/build -DCMAKE_BUILD_TYPE=Release \
    && cmake --build /tmp/build -j \
    && ctest --test-dir /tmp/build --output-on-failure
RUN cmake -S . -B /tmp/build-tsan -DCMAKE_BUILD_TYPE=Debug \
      "-DCMAKE_C_FLAGS=-fsanitize=thread -g -O1" "-DCMAKE_CXX_FLAGS=-fsanitize=thread -g -O1" \
      -DCMAKE_EXE_LINKER_FLAGS=-fsanitize=thread -DCMAKE_SHARED_LINKER_FLAGS=-fsanitize=thread \
    && cmake --build /tmp/build-tsan -j \
    && TSAN=$TSAN sh tests/tsan.sh /tmp/build-tsan
