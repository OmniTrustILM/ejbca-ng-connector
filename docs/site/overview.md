---
sidebar_position: 1
---

# EJBCA Connector

The EJBCA Connector lets ILM manage certificates of EJBCA certificate authorities and discover the
certificates EJBCA holds. It is an Authority Provider v3 and a Discovery Provider v2 in one
stateless container.

## What it connects to

EJBCA Community Edition and Enterprise Edition 8.0 or later, through its SOAP web services and its
REST API, over HTTPS with mutual TLS. It is live-tested with EJBCA CE 8.0.0, 8.3.2, 9.3.7 and 9.6.3, and with ILM Core 2.21. Each ILM
authority names the EJBCA URL, the client certificate the connector presents to EJBCA and,
optionally, the certificates it trusts for the EJBCA TLS server. The client certificate is sent to
that URL only.

The connector keeps no database and no state between requests; several replicas can run side by
side. It creates and updates EJBCA end entities itself, so no end entity has to exist before a
certificate is requested.

## Supported functions

| Function | Behaviour |
|---|---|
| Connection check | Reads the EJBCA version, refuses EJBCA older than 8.0, and checks that EJBCA authorizes the client certificate and that its role grants at least one end entity profile. |
| Issue and renew | PKCS#10 and CRMF requests on every edition; card verifiable certificate (CVC) requests on EJBCA Enterprise. Renewal reuses the end entity of the certificate. |
| Revoke | Revokes an X.509 certificate with the reason ILM sends. |
| Identify | Finds an X.509 certificate or a CVC in EJBCA under the CA, end entity profile and certificate profile of the RA profile. |
| Register | Creates the end entity from structured request content without a certificate request; a later issue uses it. |
| Approvals | A request that EJBCA holds for approval is answered as in progress, and ILM polls the connector for the status, which the connector reads from EJBCA until the request is approved, rejected or expired. Issue, renew, register and revoke are covered. |
| Request attributes | The subject DN and subject alternative name fields of the end entity profile are published as request attributes, with their required, read-only, default and allowed-value rules. |
| Structured request content | A request carries the identity as structured content, and the identity override sets the end entity subject from it. |
| CA certificates and certificate types | The certificate chain of the CA of the RA profile, and the certificate types the profile can issue. |
| CRL | The latest CRL and the latest delta CRL of the CA. |
| Discovery | Full and incremental runs over the certificates EJBCA holds, filtered by CA, end entity profile, certificate profile, status and issue time, with stop and resume. |

## Features

The descriptor declares these features:

- Authority v3: `stateless`, `certificateRequestStructured`, `certificateIdentityOverride`,
  `certificateRegistration`, `certificateStatusPolling`.
- Discovery v2: `stateless`, `discoveryIncremental`, `discoveryStopResume`.

## Requirements

- ILM platform 2.21 or a later 2.x release.
- EJBCA 8.0 or later with the protocols `Web Service`, `REST Certificate Management` and
  `REST Certificate Management V2` enabled. `REST Certificate Management` finishes the issuance of
  an approved request; `REST Certificate Management V2` serves the discovery.
- A client certificate in an EJBCA role with the access rules listed in the
  [integration guide](integration-guide.md), stored in ILM as a Secret of type key store (PKCS#12
  or JKS).
- Outbound HTTPS from the connector to EJBCA.

## Limitations

- CVC requests need EJBCA Enterprise.
- A CVC cannot be revoked through the connector.
- A CRMF request that EJBCA holds for approval is refused; use PKCS#10 for profiles that need an
  approval.
- A pending approval cannot be cancelled from ILM: EJBCA has no withdrawal by the requester, so an
  EJBCA administrator rejects the request or it expires.
- If the answer that reports an issued approved certificate is lost, a second status call reports
  the request as failed, because EJBCA has already finished the enrollment.
- EJBCA Community Edition refuses the organization identifier DN field at issuance, although an end
  entity profile can contain it and the connector publishes it; the request is answered with 400.
  EJBCA Enterprise issues it.
- Each discovery page is an EJBCA search filtered and sorted by the update time of the certificates,
  which EJBCA does not index by default. On a large database a search can exceed EJBCA's maximum query
  timeout (System Configuration, 10 s by default), and the discovery then fails. Create the index
  `certificatedata_idx_upd`, which EJBCA's `doc/sql-scripts/create-index-ejbca.sql` has commented out.
- Certificates that share one update time and fall across a page boundary of an EJBCA search, behind
  certificates the run has already delivered, can be missed by an incremental or full run when EJBCA
  returns them in a different order between two requests. A later full run usually finds them.
- Filling the certificate profile list of an RA profile makes one SOAP call to EJBCA per end entity
  profile the client certificate can use.
- With ILM Core 2.21, the RA profile form does not use the trusted certificates of the authority; see
  [Trust](integration-guide.md#trust).
- With ILM Core 2.21, a revocation held for approval stays pending in ILM; see
  [Approvals](integration-guide.md#approvals).
- With ILM Core 2.21, discovered certificates that EJBCA has revoked show as issued; see
  [Discovery](integration-guide.md#discovery).

The [integration guide](integration-guide.md) describes these in context.

## Further reading

- [Deployment](deployment.md)
- [Integration guide](integration-guide.md)
