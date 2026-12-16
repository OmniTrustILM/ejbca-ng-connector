# EJBCA NG Connector

> This repository is part of the open-source project OmniTrustILM. You can find more information about the project at [OmniTrustILM](https://github.com/OmniTrustILM/ejbca-ng-connector) repository, including the contribution guide.

The EJBCA NG Connector is a stateless Go connector that lets ILM manage certificates of EJBCA
certificate authorities (Authority Provider v3) and discover the certificates EJBCA holds
(Discovery Provider v2). It needs no database and runs as one container image,
`hub.omnitrustregistry.com/ilm/ejbca-ng-connector`, deployed with the Helm chart in
`deploy/charts/ejbca-ng-connector` or the ILM operator manifest in `deploy/operator`.

See [docs/site](docs/site) for the [overview](docs/site/overview.md),
[deployment and configuration](docs/site/deployment.md) and the
[integration guide](docs/site/integration-guide.md).

The tiers of tests, including the suite that runs the connector against an EJBCA container, are
described in [docs/testing.md](docs/testing.md). The Postman collection that exercises the connector
by hand is described in [docs/postman/README.md](docs/postman/README.md).

Build and test with Go:

```bash
go test -race ./...
go build ./cmd/ejbca-ng-connector
```
