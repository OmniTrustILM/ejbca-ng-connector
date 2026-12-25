---
sidebar_position: 1
---

# EJBCA Connector

The EJBCA Connector connects ILM to EJBCA. With it you issue, renew and revoke certificates of your
EJBCA certification authorities from ILM, and bring the certificates EJBCA already holds into the ILM
inventory.

Start here:

1. Check the [requirements](#requirements) and [limitations](#limitations) on this page.
2. [Deploy the connector](deployment.md).
3. [Connect EJBCA](integration-guide.md): prepare EJBCA, create the authority and the RA profile, and
   issue the first certificate.

## What it connects to

The connector works with EJBCA Community Edition and Enterprise Edition 8.0 or later. It has been
tested with EJBCA CE 8.0.0, 8.3.2, 9.3.7 and 9.6.3.

One connector can serve several EJBCA installations. Each one is an authority in ILM, with its own
address and its own client certificate. The connector calls EJBCA over HTTPS and identifies itself
with that client certificate; what it may do is decided by the EJBCA role of the certificate.

The connector creates and updates the EJBCA end entities itself, so you do not have to add an end
entity before you request a certificate. It stores no data and needs no database.

## Supported functions

| Function | What you can do |
|---|---|
| Issue and renew | Request certificates with PKCS#10 and CRMF requests. EJBCA Enterprise also issues card verifiable certificates (CVC). |
| Revoke | Revoke an X.509 certificate with a reason. |
| Register | Create the end entity first and issue its certificate later. |
| Approvals | Use EJBCA approval profiles. ILM shows the request as in progress until it is decided in EJBCA. |
| Request form | Fill in the subject and subject alternative name fields of the EJBCA end entity profile, with its required, read-only, default and allowed values. |
| CA certificates and CRLs | Get the certificate chain, the latest CRL and the latest delta CRL of the CA. |
| Discovery | Find the certificates EJBCA holds, all of them or only those changed since the last run. Filter by CA, profile, status and issue time. |
| Identify | Match a certificate that is already in ILM with its record in EJBCA. |

In ILM the connector is an Authority Provider v3 and a Discovery Provider v2.

## Requirements

- ILM platform 2.21 or a later 2.x release.
- EJBCA 8.0 or later with three protocols enabled: `Web Service`, `REST Certificate Management` and
  `REST Certificate Management V2`.
- A client certificate for the connector in an EJBCA role. The
  [integration guide](integration-guide.md#create-the-client-certificate) describes both.
- Network access over HTTPS from the connector to EJBCA.

## Limitations

**Certificates**

- CVC requests need EJBCA Enterprise, and a CVC cannot be revoked through the connector.
- EJBCA Community Edition cannot issue a certificate with the organization identifier field in its
  subject, even if the end entity profile offers the field. EJBCA Enterprise can.

**Approvals**

- A CRMF request cannot wait for an approval. Use PKCS#10 for profiles that need one.
- A request that waits for an approval cannot be cancelled from ILM. Reject it in EJBCA, or let it
  expire.

**Discovery**

- On a large EJBCA database, a discovery can fail because the search takes longer than EJBCA allows.
  See [Discovery on a large database](integration-guide.md#discovery-on-a-large-database).
- A run can occasionally miss a certificate when many certificates were changed at the same moment. A
  later full run usually finds it.
- Certificates that EJBCA does not store, because of their certificate profile, cannot be discovered.

**ILM 2.21**

- The RA profile form does not use the trusted certificates of the authority; see
  [Trust the EJBCA server certificate](integration-guide.md#trust-the-ejbca-server-certificate).
- A revocation that waits for an EJBCA approval stays pending in ILM; see
  [Approvals](integration-guide.md#approvals).
- Discovered certificates that are revoked in EJBCA are shown as issued; see
  [Discovery](integration-guide.md#5-discover-existing-certificates).
