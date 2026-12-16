FROM golang:1.27.5 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=2.0.0-SNAPSHOT
ARG COMMIT=dev
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w \
      -X github.com/OmniTrustILM/ejbca-ng-connector/internal/version.Version=${VERSION} \
      -X github.com/OmniTrustILM/ejbca-ng-connector/internal/version.Commit=${COMMIT}" \
    -o /out/ejbca-ng-connector ./cmd/ejbca-ng-connector

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/ejbca-ng-connector /ejbca-ng-connector
ENV PORT=8080
EXPOSE 8080
USER 65532
ENTRYPOINT ["/ejbca-ng-connector"]
