# Testing

The connector has two tiers of tests: unit tests, and an integration suite that runs the connector
against a real EJBCA Community Edition in a container. Both run from the repository root.

## Unit tests

```bash
go test -race ./...
```

Every package has its own tests. They run against in-process fake EJBCA servers built on `httptest`
whose SOAP and REST bodies are modelled on, and in part taken from, real EJBCA CE 8.0.0, 8.3.2, 9.3.7 and 9.6.3
answers: faults, certificate searches, end entity profile exports, `findUser` and CA chain answers.
The BER PKCS#12 key store is a synthetic re-encoding of the kind 9.3.7 writes, not an EJBCA answer.
The unit tests need no Docker and no network.

## Integration suite

```bash
go test -tags integration -count=1 -timeout 45m ./test/integration/ -v
```

The suite is behind the `integration` build tag, so `go test ./...` never compiles or runs it. It
needs Docker and the EJBCA CE image.

It builds the connector and runs it as two separate processes of the same binary, with debug
logging. Every flow that spans several calls, such as an approval status poll, a discovery page or a
renewal after an issue, alternates between the two processes, which shows that the connector keeps
no state. It also starts an EJBCA CE container, which it configures through EJBCA's command line:

- two CAs, one with `DC` and `E` components in its DN, for the revoke issuer DN check;
- the protocols `REST Certificate Management`, `REST Certificate Management V2` and, where the image
  has it, `REST Approval Management`;
- certificate profiles for issuing, for approvals and for discovery, an end entity profile with the
  DN and SAN fields the tests use, and an approval profile that needs one approval;
- a client certificate for the connector in a role holding only the access rules of the
  [integration guide](site/integration-guide.md), as a PKCS#12 and a JKS key store, and a second
  administrator who approves and rejects requests.

Where EJBCA has no REST Approval Management (9.3.7 and the 8.x releases), the suite approves and
rejects requests through the RA web form, so the approval tests run on every image without skips.

The tests cover the connection check with a wrong trust, an unknown client certificate and a key
store EJBCA wrote; issue, renew and revoke with PKCS#10 and CRMF; structured request content and the
identity override; request attributes from the end entity profile; username collisions; extension
data; approvals (approve, reject, revoke under approval, the disabled REST Certificate Management
protocol, CRMF refused); and discovery (full, incremental, issued-after, filters, stop and resume,
the disabled REST Certificate Management V2 protocol). After the run, the connector logs are scanned
for the key store passwords, the enrollment key and the start of each key store, and any hit fails
the run.

| Variable | Meaning |
|---|---|
| `EJBCA_IMAGE` | EJBCA image. Default `keyfactor/ejbca-ce:9.6.3`. |
| `EJBCA_LICENSE_FILE` | Path of a licence file for EJBCA Enterprise. Unset for EJBCA CE. |
| `EJBCA_CAPTURE_DIR` | Directory where the suite writes the raw SOAP and REST answers it obtains. Unset skips the capture. |
| `EJBCA_KEEP` | Set to `1`, together with `TESTCONTAINERS_RYUK_DISABLED=true`, to leave the EJBCA container running after the suite and write its connection material to `test/integration/.ejbca/`: the URL, the management CA certificate, the key stores, the passwords and the ids of the created objects. The directory is ignored by git. |

Card verifiable certificates need EJBCA Enterprise. When `getEjbcaVersion` names Enterprise, the
suite also creates a self-signed CVC CA with its own certificate and end entity profiles and runs the
card verifiable certificate tests: issue, approval, renewal with and without an outer signature,
holder reference DNs, CA chain and certificate types, discovery, identification, and the refused
revocation. The suite runs against EJBCA Enterprise through `EJBCA_IMAGE`, and `EJBCA_LICENSE_FILE`
where the image needs a licence file. The tests skip on EJBCA CE and fail if the CVC setup fails on Enterprise.

The start and configuration of EJBCA take most of a run: about 2 minutes on 9.x, 5 to 7 minutes on
8.x, whose command line starts slowly. The suite has been run against the EJBCA CE releases listed
above and against EJBCA Enterprise 9.4.2.

The suite is not part of the CI workflows: the image is large and starts slowly, so it is run on a
developer machine before a release.

## Not covered live

These are not exercised against a real EJBCA by the suite:

- Card verifiable certificates through ILM Core.
- Approval profiles that partition the approval steps: how EJBCA counts the remaining approvals
  after a rejection is verified for the accumulative profile only, because creating a partitioned
  profile needs the approval profile edit form, which the suite does not drive.
- Discovery on a large database: the effect of the unindexed update time, the maximum query count
  and the paging of certificates that share one update time was not measured; the suite pages with
  three certificates per request.

- The preselected username generation method in the ILM form: only the attribute definitions were
  checked, not the form itself.

The connector was also run end to end through ILM Core 2.21 against EJBCA CE 9.6.3 only: authority,
RA profiles, issue, renew, revoke, register, identify, the request attribute modes, uploaded
requests and discovery. An approved and a rejected issue under approval work; a revocation under
approval does not complete through Core.
