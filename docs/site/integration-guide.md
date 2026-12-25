---
sidebar_position: 3
---

# Integration guide

This guide connects an EJBCA installation to ILM. It is written for the administrator who manages EJBCA
and ILM, and assumes that the connector is [deployed](deployment.md), registered and approved in ILM.

You will:

1. [Prepare EJBCA](#1-prepare-ejbca): enable the protocols and give the connector its access.
2. [Create the authority](#2-create-the-authority) in ILM.
3. [Create an RA profile](#3-create-an-ra-profile).
4. [Issue a certificate](#4-issue-a-certificate).
5. [Discover existing certificates](#5-discover-existing-certificates), optional.

If a step fails, see [Troubleshooting](#troubleshooting).

## 1. Prepare EJBCA

### Enable the protocols

In the EJBCA Admin Web, open **System Configuration** and its tab **Protocol Configuration**, and enable:

| Protocol | Needed for |
|---|---|
| `Web Service` | Issuing, renewing and revoking certificates |
| `REST Certificate Management` | Issuing a certificate after an approval |
| `REST Certificate Management V2` | Discovering and identifying certificates |

The change takes effect at once.

### Prepare the profiles

You need an end entity profile and a certificate profile for the certificates ILM will issue. You can use
existing ones.

In the end entity profile, select the available CAs one by one. Do not use **Any CA**: the connector could
then read the profile only with access to every CA in EJBCA, including the management CA.

### Create the client certificate

The connector signs in to EJBCA with a client certificate. Issue it from a CA that EJBCA accepts for
administrators, for example `ManagementCA`:

1. In the EJBCA RA Web, select **Make New Request** under **Enroll**.
2. Select a certificate type meant for administrators, and key-pair generation **By the CA**.
3. Enter a common name, for example `ilm-connector`, a username and an enrollment code. The enrollment
   code becomes the password of the key store.
4. Select **Download PKCS#12**. The file is the key store with the certificate and its private key.

A JKS key store works as well. It must hold exactly one private key, protected with the same password as the
key store.

### Create the role

1. In the EJBCA Admin Web, open **Roles and Access Rules** and add a role, for example `ILM Connector`.
2. Under **Members**, add the client certificate, for example by its common name and issuing CA.
3. Under **Access Rules**, allow these rules. Repeat the lines with `<CA>` and `<profile>` for every CA and
   every end entity profile ILM will use:

   ```text
   /administrator/
   /ca/<CA>/
   /ca_functionality/create_certificate/
   /ca_functionality/view_certificate/
   /ca_functionality/view_certificate_profiles/
   /ra_functionality/create_end_entity/
   /ra_functionality/edit_end_entity/
   /ra_functionality/view_end_entity/
   /ra_functionality/revoke_end_entity/
   /ra_functionality/view_approvals/
   /ra_functionality/view_end_entity_profiles/
   /endentityprofilesrules/<profile>/create_end_entity/
   /endentityprofilesrules/<profile>/edit_end_entity/
   /endentityprofilesrules/<profile>/view_end_entity/
   /endentityprofilesrules/<profile>/revoke_end_entity/
   ```

If an end entity profile allows several CAs, the role needs `/ca/<CA>/` for each of them.

### Trust the EJBCA server certificate

The connector must trust the CA that issued the TLS certificate of the EJBCA server. If a public CA issued
it, there is nothing to do. For a private CA:

- **With ILM 2.21**, add the CA certificate to `TRUSTED_CERTIFICATES` of the connector, see the
  [configuration reference](deployment.md#configuration-reference). It is then trusted for every authority. The
  lists in the RA profile form of ILM 2.21 work only this way.
- **To trust the CA for one authority only**, upload its certificate to the ILM certificate inventory and select
  it in the authority. The lists in the RA profile form of ILM 2.21 then fail with a trust error.

## 2. Create the authority

1. In ILM, store the key store from [Create the client certificate](#create-the-client-certificate) as a
   [secret](https://docs.otilm.com/docs/certificate-key/concept-design/core-components/secret) of type
   `Key Store`, with its password.
2. [Create an authority](https://docs.otilm.com/docs/certificate-key/quick-start/certificate-management/create-authority)
   with the EJBCA connector and fill in:

   | Field | Value |
   |---|---|
   | EJBCA URL | Address of EJBCA without a path, for example `https://ejbca.example.com:8443` |
   | Client key store | The secret from step 1 |
   | Trusted certificates | Optional. The CA certificate of the EJBCA server, see [above](#trust-the-ejbca-server-certificate) |

When you save the authority, ILM checks the connection. The check passes when EJBCA is reachable, its version
is supported, and the role of the client certificate allows at least one end entity profile.

## 3. Create an RA profile

An RA profile decides which EJBCA profiles and CA issue the certificates.
[Create it](https://docs.otilm.com/docs/certificate-key/quick-start/certificate-management/create-ra-profile)
for the new authority and fill in:

| Field | Value |
|---|---|
| End entity profile | EJBCA end entity profile. Select it first; the next two lists depend on it. |
| Certificate profile | EJBCA certificate profile |
| Certification authority | EJBCA CA that issues the certificates |
| Username generation method | How end entities are named, see below |
| Username prefix, Username postfix | Text before and after the generated name. The prefix is `ee-` by default. |
| Send notifications | Lets EJBCA send the notifications of the end entity profile |

Then set the merge mode of the request attributes to **Connector only**. The request form then shows the
fields of the EJBCA end entity profile. With **Merge**, a field such as the common name can appear twice, and
EJBCA refuses a request that fills in both.

Enable the RA profile before you use it. Before you issue the first certificate, also make sure that the
certificates of the issuing CA and its root are in the ILM inventory and
[trusted for validation](https://docs.otilm.com/docs/certificate-key/settings/trusted-certificates).
Otherwise ILM shows the issued certificate as invalid.

### Choose the username generation method

Every certificate belongs to an EJBCA end entity, which is found by its username. Two requests with the same
username share one end entity, and the later one overwrites its subject. A renewal, or an issue after a
registration, can then produce a certificate with the wrong subject. Choose a method that never gives two
different owners the same username.

| Method | Result | Use it when |
|---|---|---|
| Random | A new end entity for every new certificate | You have no special needs |
| Subject common name | One end entity for each common name | Each common name belongs to one owner |
| Hash of the subject DN | One end entity for each full subject | Each full subject belongs to one owner |

If different systems use the same CA, give each RA profile its own prefix, so that the names cannot meet.

## 4. Issue a certificate

[Issue a certificate](https://docs.otilm.com/docs/certificate-key/quick-start/certificate-management/issue-certificate)
through the RA profile. The certificate appears in ILM, and its end entity in EJBCA under the generated
username. This confirms that the integration works.

### The request form

The form shows the subject and subject alternative name fields of the EJBCA end entity profile. Required,
read-only and prefilled fields and allowed values come from the profile. EJBCA decides the order of the
fields in the issued subject.

Two more fields can appear:

| Field | Value |
|---|---|
| Email | Email address of the end entity. Shown when the end entity profile uses one. The description says if the profile requires it. EJBCA can also copy it into the email fields of the certificate, if the profile is set up that way. |
| Extension data | Values for custom certificate extensions, one `OID=value` on each line, for example `1.2.3.4=value`. The certificate profile must contain the extension. |

### Upload a certificate request

If you upload your own certificate request, its subject and alternative names must fit the end entity
profile. These alternative names are supported: DNS name, IP address, email, URI, directory name, registered
ID, user principal name (UPN), XMPP address, SRV name, permanent identifier, GUID and Kerberos principal. A
request with any other kind is refused.

[External CSR validation](https://docs.otilm.com/docs/certificate-key/concept-design/core-components/ra-profile#external-csr-validation)
of the RA profile decides whether ILM refuses a request with unexpected fields (**Strict**) or accepts it with
a warning (**Lenient**). The connector always checks the values against the end entity profile.

### Renew, revoke and register

- **Renew** uses the end entity of the existing certificate.
- **Revoke** passes the reason you choose to EJBCA.
- **Register** creates the end entity without a certificate. The certificate you issue later uses it.

If two requests change the same end entity at the same time, one of them fails without a certificate. Submit
it again.

:::warning
This protection does not cover renewal requests for CVC with an outer signature: the certificate can get the
holder reference or profiles of the other request. While such a request runs, send no other request of any kind
for the same end entity.
:::

### Approvals

To have requests approved in EJBCA, assign an approval profile to the certificate profile or the CA. Use the
approval type **Add/Edit End Entity** for issuing, renewing and registering, and **Revocation** for revoking.

1. Submit the request in ILM. It is shown as in progress.
2. Another EJBCA administrator approves or rejects it in EJBCA.
3. ILM checks the state regularly. After the approval, the certificate is issued, the end entity is registered,
   or the certificate is revoked. After a rejection, or when the approval expires, the request fails with the
   reason.

Keep in mind:

- Approved certificates are issued through the protocol `REST Certificate Management`.
- CRMF requests cannot be used with approvals. Use PKCS#10.
- A waiting request cannot be cancelled from ILM. Reject it in EJBCA.
- For a CVC renewal request with an outer signature, only the person who approves checks that signature.
- With ILM 2.21, a revocation stays pending in ILM even after it is approved and done in EJBCA. Check the
  certificate in EJBCA.

## 5. Discover existing certificates

[Create a discovery](https://docs.otilm.com/docs/certificate-key/quick-start/certificate-discovery/create-discovery)
with the EJBCA connector and fill in:

| Field | Value |
|---|---|
| EJBCA authority | The authority from [step 2](#2-create-the-authority) |
| Certification authorities, End entity profiles, Certificate profiles | Optional filters. The lists are filled after you select the authority. A certificate must match every filter you use, and any one of the entries selected in it. |
| Statuses | Optional: active or revoked. If empty, all certificates are found, archived ones included. |
| Issued after | Optional. Finds certificates whose validity starts after this time. Used in full runs only. |

A full run reads all matching certificates. An incremental run reads only those changed since the last
discovery. Certificates whose certificate profile does not store them in the EJBCA database cannot be found. You can stop a run and resume it later. Certificates changed during a run are found by the next
one.

**Revoked certificates.** ILM 2.21 shows discovered certificates that are revoked in EJBCA as issued. The
revocation status is in the metadata of the certificate.

**Revoked CA.** When you revoke a CA in EJBCA, run a full discovery. An incremental run does not notice that
the certificates of the CA were revoked with it.

### Discovery on a large database

EJBCA has no database index for the search the discovery uses. On a large database the search can exceed the
EJBCA query timeout, 10 seconds by default, and the discovery fails. Create the index
`certificatedata_idx_upd` in the EJBCA database. EJBCA ships the statement, commented out, in
`doc/sql-scripts/create-index-ejbca.sql`.

## Troubleshooting

Look for the message shown in ILM. The connector log has more detail when `LOG_LEVEL` is `DEBUG`.

### Connection and access

| Problem | Solution |
|---|---|
| The EJBCA server certificate is not trusted | Add the CA that issued it, see [Trust the EJBCA server certificate](#trust-the-ejbca-server-certificate). Also check that the host name in the EJBCA URL is in the certificate. |
| The EJBCA server certificate is not trusted, only in the RA profile form | Add the CA to `TRUSTED_CERTIFICATES` of the connector. |
| EJBCA rejected the client certificate, or closed the connection | Check that the client certificate is valid and that EJBCA trusts the CA that issued it. |
| EJBCA does not authorize the client certificate | Add the certificate to the [role](#create-the-role). |
| The role grants no end entity profile | Add the `/endentityprofilesrules/<profile>/` rules to the role. |
| The client certificate lacks access rules | Compare the role with the [list of rules](#create-the-role). If the request form fails this way, the end entity profile allows a CA the role cannot see. |
| The key store cannot be read | Check the key store and its password in the ILM secret. |
| EJBCA is older than 8.0 | Upgrade EJBCA. |

### Issuing certificates

| Problem | Solution |
|---|---|
| The request does not satisfy the EJBCA end entity profile | The message lists the fields. Correct the request or the profile. |
| EJBCA Community Edition refuses the organization identifier | Leave the field empty. Only EJBCA Enterprise supports it. |
| The certificate profile does not allow an extension | Add the custom certificate extension to the certificate profile, or remove it from **Extension data**. |
| The CA requires a unique subject DN or unique public keys | Another end entity already has this subject or key. Use another subject or a new key, or change **Enforce unique DN** or **Enforce unique public keys** of the CA. |
| An end entity with this username exists under another end entity profile or CA | Change the username method, prefix or postfix of the RA profile. |
| EJBCA refused to write the end entity | Check the access rules for the end entity profile and the CA. If they are right, the username belongs to an end entity the role cannot see: change the username method, prefix or postfix. |
| Another request, or an administrator, changed the end entity | No certificate was issued. Submit the request again. |
| EJBCA returned an unexpected answer when several requests were sent at once | Submit the request again. |
| The signature of the certificate request is invalid | Create the certificate request again. |
| EJBCA refused the authenticated CVC request | For a renewal, sign the outer signature with the key of the current certificate and use a new key pair for the request. For the first certificate of a holder, send the request without an outer signature. Also check the access rule `/ca_functionality/create_certificate/`. |
| The issued certificate is shown as invalid | Add the certificates of the CA and its root to the ILM inventory and trust them for validation, see [step 3](#3-create-an-ra-profile). |

### Approval problems

| Problem | Solution |
|---|---|
| EJBCA refused to issue the approved certificate | Enable the protocol `REST Certificate Management`. ILM finishes the request at its next check. |
| Approvals are supported only for PKCS#10 and CVC requests | Reject the waiting request in EJBCA and submit a PKCS#10 request. |
| The approval was rejected or has expired | Submit the request again. |
| EJBCA has already finished the enrollment | The certificate was probably issued, but ILM did not receive it. Look the end entity up in EJBCA before you submit the request again. |
| The status of the end entity no longer allows enrollment | Someone changed the end entity after the approval. Check it in EJBCA. |
| The request fails after an approval because the end entity was changed | Submit the request again. The same happens when the [enrollment password key](deployment.md#enrollment-password-key) was changed while the request was waiting. |

### Discovering and identifying certificates

| Problem | Solution |
|---|---|
| The message names the protocol `REST Certificate Management V2` | Enable the protocol in EJBCA. If it is enabled, compare the role with the [list of rules](#create-the-role). |
| The message names the search filters | A selected CA or profile no longer exists in EJBCA, or the role has no access to it. Select the filters again, or add the access rule. |
| The authority is not an EJBCA authority of this connector | Select an authority created with this connector. |
| The discovery fails on a large database | See [Discovery on a large database](#discovery-on-a-large-database). |
| The certificates changed while they were read | Identify the certificate again after EJBCA has finished its changes. |
| EJBCA finds certificates without certificate data | The certificate profile does not store certificates in EJBCA, so the certificate cannot be identified. A certificate issued through this connector can still be renewed. |
