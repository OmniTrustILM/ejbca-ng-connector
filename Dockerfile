FROM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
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

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/ejbca-ng-connector /ejbca-ng-connector
ENV PORT=8080
EXPOSE 8080
USER 65532
ENTRYPOINT ["/ejbca-ng-connector"]
