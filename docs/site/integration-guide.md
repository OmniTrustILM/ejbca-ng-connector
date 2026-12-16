---
sidebar_position: 3
---

# Integration guide

This guide assumes the connector is deployed and registered in ILM. It describes how to prepare
EJBCA, configure an EJBCA authority and RA profile through the connector, and run the first
certificate operations.

## Preparing EJBCA

### Enable the protocols

In the EJBCA Admin Web, open System Configuration, Protocol Configuration and enable:

| Protocol | Used for |
|---|---|
| `Web Service` | End entity management, CRMF and CVC requests, revocation, CA certificates and CRLs. |
| `REST Certificate Management` | Issuing a certificate after its approval. |
| `REST Certificate Management V2` | Discovery and identification of certificates. |

`Web Service` may already be enabled; on EJBCA CE it worked without enabling anything. A disabled
protocol makes EJBCA refuse the call at once; no restart is needed after enabling it.

### Create the client certificate and its role

The connector authenticates to EJBCA with a client certificate.

1. Issue a certificate for the connector from a CA EJBCA trusts, for example as an end entity of
   its own, and export it with its key as a PKCS#12 or JKS key store. EJBCA 9.3.7 and 8.x write a
   BER-encoded PKCS#12 and 9.6.3 a DER-encoded one; the connector accepts both.
2. Create an EJBCA role, for example `ILM Connector`, add the client certificate as a member
   (for example by common name and issuing CA), and give the role these access rules:

   | Access rule | Needed for |
   |---|---|
   | `/administrator/` | Administrator access to the web services. |
   | `/ca/<issuing CA>/` for each CA the connector uses | Issuing and reading the CA. |
   | `/ca_functionality/create_certificate/` | Issuing certificates. |
   | `/ca_functionality/view_certificate/` | Reading and searching certificates. |
   | `/ca_functionality/view_certificate_profiles/` | Listing certificate profiles. |
   | `/ra_functionality/create_end_entity/` | Creating end entities. |
   | `/ra_functionality/edit_end_entity/` | Updating end entities. |
   | `/ra_functionality/view_end_entity/` | Reading end entities. |
   | `/ra_functionality/revoke_end_entity/` | Revoking certificates. |
   | `/ra_functionality/view_approvals/` | Reading approval requests. |
   | `/ra_functionality/view_end_entity_profiles/` | Reading the end entity profile for the request attributes. |
   | `/endentityprofilesrules/<end entity profile>/create_end_entity/`, `edit_end_entity/`, `view_end_entity/` and `revoke_end_entity/`, for each end entity profile the connector uses | Working with the end entities of that profile. |

   The connector reads the end entity profile to publish its request attributes, which needs
   access to every CA the profile allows. An end entity profile set to any CA is refused unless
   the role has access to every CA, the management CA included. Give each end entity profile an
   explicit list of CAs.

An end entity of a profile outside the role is invisible to the connector, and the connector cannot
change it.

### Trust

The connector trusts the EJBCA TLS server through the system trust, `TRUSTED_CERTIFICATES` and the
authority's trusted certificates. Import the issuing CA of the EJBCA TLS certificate into ILM as a
certificate and name it in the authority, or add it to `TRUSTED_CERTIFICATES`. The connection uses
TLS 1.2 or later and has no option to trust every certificate. The client certificate is sent only to
the EJBCA URL of the authority.

ILM Core 2.21 sends the trusted certificates of the authority without their content to the callbacks
of the RA profile form, which fill the end entity profile, certificate profile and CA lists. Those
calls trust only the system trust and `TRUSTED_CERTIFICATES`, so set `TRUSTED_CERTIFICATES` to the
issuing CA of the EJBCA TLS certificate when the EJBCA server certificate is not in the system trust.
All other calls receive the certificates with their content.

## Registering the authority

Create an authority in ILM against this connector and fill in:

| Attribute | Meaning |
|---|---|
| EJBCA URL | Address of the EJBCA instance: `https://`, host and optional port, without a path. |
| Client key store | Secret of type key store (PKCS#12 or JKS) holding the client certificate and key the connector presents to EJBCA. |
| Trusted certificates | Optional. Root and intermediate CA certificates from the ILM inventory, trusted for the EJBCA TLS server, in addition to the system trust and `TRUSTED_CERTIFICATES`. |

When the authority is saved, ILM checks the connection: the connector reaches EJBCA with the client
certificate, reads its version, and checks that EJBCA authorizes the certificate and that its role
grants at least one end entity profile. The EJBCA version is stored as authority metadata.

## Creating an RA profile

An RA profile fixes how the connector creates EJBCA end entities and which EJBCA objects issue the
certificates.

| Attribute | Meaning |
|---|---|
| End entity profile | EJBCA end entity profile of the end entities the connector creates. The list shows the profiles the client certificate can use. |
| Certificate profile | EJBCA certificate profile that issues the certificates. The list shows the profiles the end entity profile allows. |
| Certification authority | EJBCA CA that issues the certificates. The list shows the CAs the end entity profile allows. |
| Username generation method | How the end entity username is derived: random, the subject common name, or a hash of the subject DN. |
| Username prefix, postfix | Text put before and after the derived username. The prefix is `ee-` by default. |
| Send notifications | Lets EJBCA send the notifications configured in the end entity profile. |

The end entity password is derived from the username and a random value of each request with
`EJBCA_ENROLLMENT_PASSWORD_KEY`; the connector never stores it. When two requests change the same end
entity at the same time, the overtaken one gets no certificate and has to be retried.

This does not hold for authenticated CVC requests, for which EJBCA replaces the password itself: such
a request can return a certificate with the holder reference or profiles of the other request. Do not
send them for one end entity at the same time as other requests. Requests that wait for an approval
are not affected.

Two identities with the same derived username share one end entity. A later request overwrites the
stored subject, and an issue after a registration, or a renewal, without structured content then uses
the later subject. Choose a username method that keeps identities apart: random, or the hash of the
subject DN when no two identities share the whole subject DN.

If the derived username belongs to an end entity under another end entity profile or CA, issuing is
refused until the username method, prefix or postfix is changed.

## Issuing certificates

### Request attributes

When a certificate is requested through an RA profile, ILM asks the connector for the request
attributes. The connector reads the end entity profile and publishes one attribute for each subject
DN field and subject alternative name field it defines: common name, organization, organizational
unit, country, locality, state, domain component, email address, DNS name, IP address, URI, user
principal name and a few more. Each attribute is required, read-only, prefilled or limited to
allowed values as the profile says, and repeats as often as the profile allows. A profile field the
connector does not know is left out. EJBCA orders the subject DN itself, so the order of the
request does not decide the order of the issued subject.

The request attributes follow the mode of the RA profile. With the connector's attributes only, ILM
shows the end entity profile fields. With the merge mode, ILM shows the platform's attributes and the
connector's; a platform attribute and a connector attribute for the same subject field, such as the
common name, both appear and both are required. A request that ILM builds from them then holds two
values for that field, which EJBCA refuses. Use an RA profile with the connector's attributes only,
or a static set that does not overlap the end entity profile fields.

For an uploaded certificate request, `externalCsrValidationStrict` decides what ILM does. When it
is true, ILM checks the request against the attributes of the profile and refuses subject fields
outside them. When it is false, ILM accepts the request with warnings. In both cases ILM does not
check values drawn from a list; the connector checks the request against the end entity profile and
refuses a disallowed value with 422.

While ILM creates an RA profile, it asks the connector for the CA chain before the profile has its
attributes; the connector answers 400 and ILM creates the profile anyway. The chain is available
afterwards; certificates issued before the chain is in ILM's inventory show the validation status
Invalid.

A fresh issue from ILM Core 2.21 carries no `ejbcaUsername` metadata; the connector derives the
username from the RA profile. Renewal, revocation and status calls carry it.

ILM Core 2.21 sends the certificate request on issue and no structured request content; the
structured content is used by registration and by other clients.

When the request carries its identity as structured content, the connector sets the subject and
subject alternative names of the end entity from it and checks them against the end entity profile
first. A violation is answered with 422 and lists the fields. A field the profile copies from the
common name is filled from it, and a profile that merges the DN with its defaults supplies the
required fields the request leaves out. Without structured content, the identity comes from the
certificate request. Its subject alternative names are carried when EJBCA takes them: DNS name,
email, URI, IP address, directory name, registered ID, and the other names UPN, XMPP address, SRV
name, permanent identifier, GUID and Kerberos principal; a request with any other name type is
answered with 400. With the identity override, the intact certificate request is sent to EJBCA
while the end entity takes its subject from the structured content; the end entity profile and
certificate profile must allow that.

The issue form also offers an email address, when the end entity profile uses one, and extension
data. The form leaves the email address optional, because a renewal does not send it, and its
description says when the profile requires it: EJBCA then refuses a new end entity without one.
Extension data is one `OID=value` per line for custom certificate extensions; EJBCA refuses it
unless the certificate profile has a matching custom certificate extension.

When the end entity profile merges its values into web service requests, EJBCA also fills the
profile's first subject and first alternative name email field from that email address. These fields
are then optional in the request attributes, even if the profile requires them. EJBCA refuses the
request when a required one gets neither a value nor the email address.

### Renewal, revocation and registration

Renewal uses the end entity named in the certificate's `ejbcaUsername` metadata, or finds it from
the existing certificate. Revocation sends the reason ILM chooses. Registration creates the end
entity from structured request content without a certificate request, and the issue that follows
uses it.

## Approvals

To require an approval, assign an EJBCA approval profile to the certificate profile or the CA for
the approval types Add/Edit End Entity (issue, renew and register) and Revocation.

When EJBCA holds a request for approval, the connector answers that the request is in progress and
ILM polls its status. The approval is decided in EJBCA by an administrator other than the
requester. When it is approved, the next status poll finishes the issuance and returns the
certificate, or reports that EJBCA has executed the revocation. A rejected or expired approval is
reported as failed with the reason.

- Issuing an approved certificate needs the protocol `REST Certificate Management`.
- Under approval, the approval is the only check of the outer signature of an authenticated CVC
  renewal request.
- A CRMF request cannot wait for an approval and is refused; use PKCS#10.
- EJBCA has no withdrawal by the requester, so a pending request is not cancelled from ILM.
- With ILM Core 2.21, a revocation held for approval stays pending in ILM after the approval: Core
  does not keep the connector's answer and the status polls cannot find the request. Issuing under
  approval is not affected.
- The status poll is idempotent. Once a request has been finalized, a second poll after a lost
  answer reports it as failed.

## Discovery

Create a discovery in ILM with the EJBCA discovery provider and fill in:

| Attribute | Meaning |
|---|---|
| EJBCA authority | An authority of this connector; its URL, client key store and trusted certificates are used. An authority of another connector is refused. |
| Certification authorities, end entity profiles, certificate profiles | Optional filters. A certificate must match every list that is filled, and any entry within a list. The lists are filled after the authority is picked. |
| Statuses | Optional: active, revoked. Without a status, certificates of every status are discovered, archived ones included. |
| Issued after | Optional. Compares the start of a certificate's validity and applies to full runs only. |

The discovery reads the certificates through the protocol `REST Certificate Management V2`, in pages
of `EJBCA_SEARCH_PAGE_SIZE` certificates (see the
[configuration reference](deployment.md#configuration-reference)). An incremental run starts 15
minutes before the time ILM Core reports as the last discovery, so certificates that changed in that
margin are read again. Certificates changed after a run started are left for the next run. A run can
be stopped and resumed.

Revoking a CA in EJBCA revokes its certificates without changing their update time, so incremental
runs do not deliver those revocations. Run a full discovery after revoking a CA.

ILM Core 2.21 shows discovered certificates that EJBCA has revoked as issued: discovery v2 has no
status field, so the revocation status is only in the metadata of the certificate.

## Verifying the setup

1. Save the authority and confirm the connection check passes.
2. Create an RA profile, open the request attributes of one certificate request, and issue one
   certificate.
3. Run one discovery against the authority and confirm that it finds the certificate.

## Troubleshooting

- **The server certificate is not trusted.** Add the issuing CA of the EJBCA TLS certificate to the
  authority's trusted certificates, or to `TRUSTED_CERTIFICATES` for every authority.
- **EJBCA rejected the client certificate, or closed the connection.** Check that the certificate in
  the key store is valid and issued by a CA EJBCA trusts.
- **EJBCA does not authorize the client certificate.** The TLS handshake succeeded but no EJBCA role
  contains the certificate. Add it to a role with the access rules above.
- **The role of the client certificate grants no end entity profile.** Add the
  `/endentityprofilesrules/<end entity profile>/` rules for the end entity profiles the connector
  uses.
- **The key store cannot be read: the password is wrong or the key store is damaged.** Check the
  Secret that holds the key store and its password.
- **The server certificate is not trusted, and the request carried the trusted certificates without
  their content.** The call comes from an RA profile form of ILM Core 2.21; set
  `TRUSTED_CERTIFICATES` on the connector.
- **EJBCA is older than 8.0.** Upgrade EJBCA; the connector does not support older versions.
- **The client certificate lacks the access rules it needs.** Add the missing rule from the list
  above. The request attributes also fail this way when the role cannot see every CA the end entity
  profile allows; give the end entity profile an explicit CA list.
- **EJBCA refused to write the end entity with the username named in the message.** Either an end
  entity with that username exists under an end entity profile outside the client certificate's
  role, or the client certificate lacks the access rules for the end entity profile or CA of the RA
  profile. Check both; change the username method, prefix or postfix if the first is the cause.
- **An end entity with the derived username exists under another end entity profile or CA.** Change
  the username method, prefix or postfix of the RA profile.
- **The request does not satisfy the EJBCA end entity profile.** The answer lists the fields; fix
  the request or the profile. Filling the organization identifier fails on EJBCA Community Edition,
  which does not support the field at issuance.
- **The EJBCA certificate profile does not allow an extension of the extension data.** Add a matching
  custom certificate extension to the certificate profile, or remove the extension from the request.
- **EJBCA refused the certificate request: its signature is invalid.** The proof of possession of a
  CRMF request failed; build the request again.
- **EJBCA refused the authenticated CVC request.** No earlier certificate of the end entity and no CA
  certificate verifies the outer signature, the request reuses the key of an earlier certificate of
  the end entity, or the client certificate lacks the access rule `/ca_functionality/create_certificate/`.
  Sign the outer signature with the key of the current certificate, or send a first request without an
  outer signature, and use a new key pair; check that the connector's role holds the access rule.
- **Another request, or an administrator, changed the EJBCA end entity.** Two requests used the same
  end entity at the same time, or a later request was approved before this one was finished. No
  certificate was issued for this request; submit it again. A request that waited for an approval
  fails the same way when `EJBCA_ENROLLMENT_PASSWORD_KEY` was changed in the meantime.
- **EJBCA returned an unexpected answer (502) to simultaneous requests for one end entity.** EJBCA
  could not save both changes. Retry the request.
- **EJBCA has already finished the enrollment of this end entity.** Usually the certificate was issued
  by this request and its answer was lost, or by a later request for the same end entity. Look the end
  entity up in EJBCA before submitting the request again.
- **The status of the EJBCA end entity no longer allows enrollment.** The status was changed after the
  approval, for example by an administrator. Check the end entity in EJBCA.
- **The CA requires a unique subject DN, or unique public keys, and another end entity already holds
  one.** The CA setting "Enforce unique DN" or "Enforce unique public keys" refuses the request.
  Use a new key pair or a different subject, or change the CA setting.
- **EJBCA refused to issue the approved certificate: enable the protocol `REST Certificate
  Management`.** Enable it in System Configuration, Protocol Configuration; the next status poll
  finishes the request.
- **The discovery is refused and names the protocol `REST Certificate Management V2`.** Enable that
  protocol in EJBCA.
- **The discovery is refused and names the filters.** A filter names a CA, end entity profile or
  certificate profile that EJBCA does not know; pick the entries again from the lists.
- **The certificates EJBCA finds for this one changed while they were read; identify the certificate
  again.** Identifying a certificate reads every certificate EJBCA finds for its serial number or, for
  a CVC, its holder. EJBCA issued, removed or updated some of them during every read. Identify again
  once that is done.
- **EJBCA finds certificates without certificate data for this one, so the certificate cannot be
  identified.** EJBCA counts certificates whose certificate profile does not store certificate
  data, but does not return them, so the connector cannot tell whether one of them is the
  certificate. Such certificates cannot be identified; renew with the `ejbcaUsername` metadata
  instead.
- **EJBCA needs an approval for this end entity, and approvals are supported only for PKCS#10 and
  CVC requests.** EJBCA has queued an approval request for the end entity. Reject it in EJBCA or
  let it expire, then submit the request again as PKCS#10.
- **An administrator rejected the approval request, or it has expired.** Submit the request again.
- **EJBCA does not let the requester withdraw an approval request.** Reject the request in EJBCA, or
  let it expire.
