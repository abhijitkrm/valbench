# pqnet image: upstream cosmos/evm v0.8.0 evmd (CometBFT v0.40.1, Cosmos SDK v0.55.2)
# plus the pqload transfer generator. Built from source at a pinned commit.
FROM golang:1.26.12-bookworm AS build
ARG EVM_COMMIT=64247991664335b87e11fe513cf13af87cc6f910
RUN git clone --filter=blob:none https://github.com/cosmos/evm.git /src \
 && cd /src && git checkout "$EVM_COMMIT"
WORKDIR /src
COPY load/ /src/pqbench/load/
COPY check/ /src/pqbench/check/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    cd evmd && CGO_ENABLED=1 go build -trimpath -tags netgo -o /out/evmd ./cmd/evmd \
 && cd /src && CGO_ENABLED=0 go build -trimpath -o /out/pqload ./pqbench/load \
 && CGO_ENABLED=0 go build -trimpath -o /out/pqcheck ./pqbench/check

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends jq curl ca-certificates procps \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/evmd /out/pqload /out/pqcheck /usr/local/bin/
COPY init.sh /kit/init.sh
ENV HOME=/tmp
