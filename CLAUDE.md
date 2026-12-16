# CLAUDE.md

Facts the repository does not show by itself. Build, test and deployment steps are in
`README.md`, `docs/testing.md` and `docs/site/`.

## Tooling

- golangci-lint and govulncheck must be built with the Go version in `go.mod`; binaries built with
  an older Go cannot load this module. Lint the integration suite with `--build-tags integration`,
  otherwise golangci-lint never sees `test/integration`.
- The integration suite needs Docker and a local EJBCA CE image (`EJBCA_IMAGE`); it pulls nothing
  else and is not run in CI.

## EJBCA behaviour that shaped the code

- EJBCA approvals guard end entity writes (`editUser`, `revokeCert`), not issuance. REST
  `pkcs10enroll`, `enroll` and WS `certificateRequest` refuse approval-protected profiles and
  overwrite the subject from the CSR, so enrollment stays SOAP: `editUser` carries the request in
  the extended information key `CERTIFICATE_REQUEST`, and status calls REST `finalize` after the
  approval. CRMF cannot be kept that way and is refused under approval.
- EJBCA CE has no requester withdraw of an approval request, so cancel is always refused.
- CVC CAs exist only in EJBCA Enterprise; CVC paths are unit-tested only.
- Certificate search pages by keyset on `UPDATE_TIME`: EJBCA has no tiebreaker in its ORDER BY and
  clamps `page_size` silently, which is why the checkpoint carries `seen` fingerprints and `size`.
- `getEjbcaVersion` needs no authorization; the connection check proves the client certificate with
  `getAuthorizedEndEntityProfiles`.
- EJBCA 9.3.7 writes BER-encoded PKCS#12 key stores, which go-pkcs12 cannot read;
  `internal/ejbca/ber.go` re-encodes them after checking the MAC.

## Rules

- Never log key stores, passwords or secret attributes; DEBUG body logs are scrubbed.
- Never return raw EJBCA fault text: match EJBCA error codes and write the connector's own message.
