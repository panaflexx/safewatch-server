FROM debian:bookworm-slim AS build

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    libsqlite3-dev \
    libssl-dev \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY classyc/ classyc/
COPY safewatch-server/ safewatch-server/

RUN cmake -S classyc -B classyc/build-docker \
      -DCMAKE_BUILD_TYPE=Release \
      -DCLASSYC_BUILD_CYBORG=ON \
    && cmake --build classyc/build-docker --target classyc cyborg b2obj -j2

RUN mkdir -p classyc/bin \
    && cp classyc/build-docker/bin/classyc classyc/build-docker/bin/cyborg classyc/build-docker/bin/b2obj classyc/bin/ \
    && /src/classyc/bin/cyborg build --release \
      -p safewatch-server/devices/cyproj.toml \
    && /src/classyc/bin/cyborg build --release \
      -p safewatch-server/admissions/cyproj.toml \
    && /src/classyc/bin/cyborg build --release \
      -p safewatch-server/sessions/cyproj.toml \
    && /src/classyc/bin/cyborg build --release \
      -p safewatch-server/cyproj.toml

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    libsqlite3-0 \
    libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /data safewatch \
    && mkdir -p /data \
    && chown -R safewatch:safewatch /data

COPY --from=build /src/safewatch-server/build/release/ /app/build/release/
COPY --from=build /src/safewatch-server/devices/build/release/ /app/devices/build/release/
COPY --from=build /src/safewatch-server/admissions/build/release/ /app/admissions/build/release/
COPY --from=build /src/safewatch-server/sessions/build/release/ /app/sessions/build/release/
COPY --from=build /src/safewatch-server/sessions/local-users.json /app/sessions/local-users.json

USER safewatch
WORKDIR /data
