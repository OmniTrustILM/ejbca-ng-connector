# Postman collection

`ejbca-ng-connector.postman_collection.json` is a manual test collection for this connector's own
HTTP surface. It drives **the connector**, which reaches EJBCA with the client keystore you put in
the environment. No ILM Core is involved: the request bodies are what Core sends. Import it
together with `ejbca-ng-connector.postman_environment.json`.

The environment is secret-free. `clientKeystoreBase64` and `clientKeystorePassword` are
`secret`-type variables with empty values, and no certificate, key or host of an EJBCA ships with
it. Fill them in locally and do not commit the filled environment.

## Start the connector

The connector keeps no state. Run it from the repository root:

```bash
PORT=8080 EJBCA_ENROLLMENT_PASSWORD_KEY=$(openssl rand -base64 32) go run ./cmd/ejbca-ng-connector
```

`connectorUrl` defaults to `http://localhost:8080`. See the [deployment guide](../site/deployment.md)
for the configuration.

## Get an EJBCA

### An EJBCA from the integration suite

The suite configures a throw-away EJBCA CE and can leave it running (needs Docker and the local
image, see [testing](../testing.md)):

```bash
EJBCA_KEEP=1 TESTCONTAINERS_RYUK_DISABLED=true \
  go test -tags integration -count=1 -timeout 30m ./test/integration/ -run TestInfo -v
```

It writes `test/integration/.ejbca/` (ignored by git, files readable by you only):

| File | Fills |
|---|---|
| `ejbca-url` | `ejbcaUrl` (the URL is reachable from the connector on this machine) |
| `managementca.der.b64` | `trustedCertificateBase64` |
| `connector-admin.p12.b64` | `clientKeystoreBase64` |
| `passwords.env` | `ADMIN_PASSWORD` is `clientKeystorePassword`; `APPROVER_PASSWORD` is for the approver below |
| `ids.env` | `ISSUING_CA_ID` and `ISSUING_CA_NAME` are `caId` and `caName`; `EEP_TEST_ID` is `endEntityProfileId`; `CP_TEST_ID` is `certificateProfileId`; `CP_APPROVAL_ID` is `approvalCertificateProfileId`. The names are `ILMTest` (end entity profile and certificate profile), `ILMApproval` (approval certificate profile) and `ILMIssuingCA` |

The callbacks in folder 2 list the same ids and names. When you are done, remove the container
(`docker rm -f <id>`, the id is in the suite's output) and `test/integration/.ejbca/`.

### An own EJBCA

Prepare it as described in the [integration guide](../site/integration-guide.md): the protocols, the
client certificate with its role, and the trust. Fill `ejbcaUrl`, the Base64 of the CA certificate
that signed EJBCA's TLS certificate (`trustedCertificateBase64`, DER), and the Base64 of the client
PKCS#12 key store with its password. The ids and names of the profiles and the CA are what the
callbacks in folder 2 answer.

## Variables

| Variable | Purpose |
|---|---|
| `connectorUrl` | Base URL of the running connector. |
| `ejbcaUrl` | EJBCA base URL. |
| `trustedCertificateBase64` | Base64 DER certificate EJBCA's TLS certificate chains to. |
| `clientKeystoreBase64` | Base64 of the client PKCS#12 key store. Secret, empty by default. |
| `clientKeystorePassword` | Password of the key store. Secret, empty by default. |
| `endEntityProfileId` / `endEntityProfileName` | End entity profile of the RA profile. |
| `certificateProfileId` / `certificateProfileName` | Certificate profile of the RA profile in folders 3 and 5. |
| `approvalCertificateProfileId` / `approvalCertificateProfileName` | Certificate profile with an approval profile, used in folder 4. |
| `caId` / `caName` | CA of the RA profile. |
| `csrBase64` | Base64 DER PKCS#10 request used by issue and renew (see below). |
| `approvalCsrBase64` | Request of folder 4. |
| `boundCsrBase64` | Request of the issue bound to the registration. |
| `discoveryRunId` | Run id of the discovery requests. The initiate requests set a new one. |
| `discoverSince` | RFC 3339 time for "Initiate (since time)", for example `2026-01-01T00:00:00Z`; set it before sending that request. |
| `discoveryMaxItems` | Page size of the results request (default `100`). |
| `issueMeta` / `renewMeta` / `registerMeta` / `revokeMeta` / `approvalMeta` / `approvedMeta` | Metadata the requests save and the next ones replay. `[]` until saved. |
| `issuedCertificateBase64` / `approvalCertificateBase64` | Certificates the requests save for renew, identify and revoke. |
| `discoveryCheckpoint` / `discoveryAfterSequence` | Checkpoint and last sequence of the run, saved by the discovery requests. |

## Generate the CSRs

Three requests send a CSR, and EJBCA refuses a subject DN or a public key that another end entity
of the CA already has (the CA settings "Enforce unique DN" and "Enforce unique public keys"; the
refusal is answered 502). So each needs its own key and its own common name, and new ones for each
run. Each request must also match the end entity profile (`ILMTest` requires a country and a common
name):

```bash
for name in csr approval bound; do
  openssl req -new -newkey rsa:2048 -nodes -keyout "$name.key" -subj "/C=CZ/CN=postman-$name-$RANDOM" -out "$name.csr"
  openssl req -in "$name.csr" -outform DER | base64 | tr -d '\n'; echo
done
```

Paste the lines into `csrBase64` (issue and renew), `approvalCsrBase64` (folder 4) and
`boundCsrBase64` (the issue bound to the registration). Keep the `.key` files out of the
repository. "Register" adds a random suffix to its subject itself.

## Folders

1. **Connector baseline**: needs only the running connector.
2. **Authority**: needs `ejbcaUrl`, the trust and the key store; the callbacks and the RA profile
   requests also need `endEntityProfileId`, `certificateProfileId`/`Name` and `caId`/`Name`.
3. **Certificates**: send in order (request and issue attributes, issue, renew, identify, revoke,
   register, issue bound to the registration). Issue saves `issueMeta` and
   `issuedCertificateBase64`; renew replays `issueMeta` and replaces the certificate with the
   renewed one; revoke and identify use it. Register saves `registerMeta` for the bound issue.
4. **Approvals**: needs `approvalCertificateProfileId`/`Name`. Issue answers 202 and saves
   `approvalMeta`. Approve the request in EJBCA (below), then send "Issue status" again: it
   answers `completed` with the certificate and saves `approvalCertificateBase64`. "Revoke
   (approval profile)" answers 202 and saves `revokeMeta`; approve it the same way and send
   "Revoke status". "Issue cancel" answers 422 because EJBCA has no withdrawal by the requester.
5. **Discovery**: run "Initiate (full)" (or "Initiate (since time)") first; each request saves what
   the next replays. Send "Results" again until `more` is `false`. Status, stop, resume and cancel
   answer for the run saved in `discoveryRunId`. A small run completes at once: stop and resume then
   answer 422, and cancel answers 204.

### Approve a request in EJBCA

The approval id is the `approvalRequestId` in `approvalMeta` / `revokeMeta`. Decide it as an
administrator other than the connector's, here the suite's `approver-admin`. `curl` needs PEM, so
convert its key store first (the file holds a private key: delete it afterwards):

```bash
cd test/integration/.ejbca
. ./passwords.env
openssl pkcs12 -in approver-admin.p12 -passin env:APPROVER_PASSWORD -nodes -out approver.pem
curl --cacert managementca.pem --cert approver.pem -H 'Content-Type: application/json' \
  -d '{"approve": true, "comment": "postman"}' \
  "$(cat ejbca-url)/ejbca/ejbca-rest-api/v1/approval/<approvalRequestId>/process"
rm approver.pem
```

EJBCA CE 9.3.7 and 8.x have no REST approval management: approve in the admin web there. The finishing
issue needs the protocol `REST Certificate Management` enabled.
