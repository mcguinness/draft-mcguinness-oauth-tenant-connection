---
title: "Workload Issuer Trust with Tenant Connection Authorization"
abbrev: "Workload Issuer Trust"
category: std
docname: draft-mcguinness-oauth-tenant-connection-workload-latest
submissiontype: IETF
number:
date:
v: 3
keyword:
 - federation
 - workload identity
 - bootstrap
 - OAuth

author:
 -
    fullname: Karl McGuinness
    organization: Independent
    email: public@karlmcguinness.com

normative:
  TENANT-CONNECTION:
    title: "Tenant Connection Authorization Using OAuth 2.0"
    target: "https://datatracker.ietf.org/doc/draft-mcguinness-oauth-tenant-connection/"
    seriesinfo:
      Internet-Draft: draft-mcguinness-oauth-tenant-connection-latest
    author:
      - ins: K. McGuinness
    date: false
  I-D.carleton-workload-authz-grant:
  I-D.ietf-oauth-identity-assertion-authz-grant:

informative:
  RFC6755:

--- abstract

This profile authorizes one workload issuer registration for one
recipient tenant. It describes how the receiving authorization server
checks the intended recipient before issuing a token.

--- middle

# Introduction

A workload identity provider signs authorization grants for the
workloads of its tenants. An authorization server that accepts these
grants needs a registration of the workload identity provider for the
tenant whose resources the workloads access. If the authorization server
serves several tenants, identifying the workload tenant alone does not
indicate which of those tenants a grant is for.

This document defines a profile of {{TENANT-CONNECTION}} that
establishes the registration described in
{{Section 6 of I-D.carleton-workload-authz-grant}} between one workload
tenant and one application tenant. The workload identity provider
includes the identifier of the application tenant in every grant that it
signs. The receiving authorization server verifies both tenants and
applies its authorization policy to each grant.

A registration does not grant permissions and does not create a workload
client or credential.

## Requirements Notation and Conventions

{::boilerplate bcp14-tagged}

## Terminology

This document uses the terms defined in
{{Section 1.2 of TENANT-CONNECTION}} and the term "workload identity
provider" defined in {{Section 2 of I-D.carleton-workload-authz-grant}}.
The application operates the OAuth client, and the publisher operates
the workload identity provider for its tenant.

This document defines the following term:

Receiving authorization server
: The authorization server to which workloads present grants.

# Authorization Request {#registration}

## Authorization Details

This service is identified by the type
`urn:ietf:params:oauth:tenant-connection:workload`. The authorization
details object MUST contain the `authorization_server` member
({{Section 3 of TENANT-CONNECTION}}), which identifies the receiving
authorization server.

The following is an example of the decoded `authorization_details`
parameter. Acme's workloads run in tenant `B9` of the workload identity
provider and need access to tenant `P42` of Payroll, an application:

~~~ json
[
  {
    "type":
      "urn:ietf:params:oauth:tenant-connection:workload",
    "tenant": "B9",
    "aud_tenant": "P42",
    "authorization_server": "https://as.payroll.example"
  }
]
~~~

## Tenant Verification and Administrator Authorization {#verification}

Each provider MUST independently verify tenant correspondence as
described in {{Section 5 of TENANT-CONNECTION}}. First contact is
prohibited, so each provider needs ownership evidence.

Each provider MUST verify that the administrator is authorized to
establish workload trust between the specified workload and application
tenants. Common ownership alone is insufficient. A provider MAY require
additional evidence of the assignment under local policy. A single
sign-on (SSO) configuration establishes neither workload trust nor
authority to approve it.

The publisher MUST verify the receiving authorization server as
described in {{Section 10.1 of TENANT-CONNECTION}}. In the example, the
publisher's trusted operator information for Payroll maps `P42` to
`https://as.payroll.example`, which is outside the application origin.

The application completes its checks before sending the pushed
authorization request. If a check by the publisher fails, the
authorization endpoint returns the `access_denied` error code. Both
providers recheck these requirements before they commit.

# Configuration Response {#configuration}

The publisher derives the configuration from its records and the
approved request. In addition to the members defined in
{{Section 9.2 of TENANT-CONNECTION}}, the configuration response
contains the following members:

`issuer_tenancy`
: REQUIRED. The value `dedicated` identifies an issuer that signs grants
  only for this tenant and has never signed grants for another tenant.
  The value `shared` identifies any other issuer. The application MUST
  reject any other value.

`selector`
: REQUIRED for a shared issuer and prohibited for a dedicated issuer. An
  object with two REQUIRED string members. The `claim` member is the
  name of a signed top-level claim whose values the publisher assigns.
  The `value` member is the exact value of that claim for the approved
  tenant. The application MUST reject a missing or unexpected selector.

The `issuer` member also identifies the workload issuer. This profile
does not support a workload issuer that differs from the issuer of the
publisher's authorization server, such as a separate issuer for each
cluster. Setup verifies the operator and tenant only for the publisher's
issuer, so a different workload issuer would need its own verification.

The following is an example of the content of the response:

~~~ json
{
  "application": "https://payroll.example",
  "aud_tenant": "P42",
  "issuer": "https://build.example",
  "tenant": "B9",
  "issuer_tenancy": "shared",
  "selector": {"claim": "org_id", "value": "84729361"}
}
~~~

In this example, the `org_id` claim has the immutable value `84729361`
for tenant `B9`. A mutable value, such as an organization name, is
unsuitable. {{Section 6.3 of I-D.carleton-workload-authz-grant}}
recommends a dedicated issuer or the `tenant` claim defined in
{{Section 3.1 of I-D.ietf-oauth-identity-assertion-authz-grant}}.

The application MUST verify the four identity values and bind the
configuration to the requested receiving authorization server. After
confirmation and immediately before installation, the application MUST
repeat the configuration request and verify that the result is
unchanged. Otherwise, the application could install trust in an issuer
that the publisher has just withdrawn.

The publisher MUST NOT reassign a selector value to another tenant under
the same issuer and claim. The publisher MUST NOT use a dedicated issuer
for another tenant, even after the removal of all registrations that
rely on it.

# Workload Grants

## Registered Values

Each registration binds a source to a target. The application stores the
following values together:

* For the source, the verified workload issuer, the `jwks_uri` value
  from its authorization server metadata, the workload tenant, and the
  selector if the issuer is shared.
* For the target, the issuer identifier of the receiving authorization
  server and the exact application tenant.

The application can update the stored `jwks_uri` value when the metadata
of the same workload issuer changes, as described in
{{Section 14.1 of TENANT-CONNECTION}}. For this purpose, the metadata
only needs an `issuer` value that matches exactly and a `jwks_uri`
value. The other values do not change without a new authorization.

## Grant Contents

The workload identity provider MUST include the approved application
tenant as the `aud_tenant` claim in every signed grant for the
registration, even if the receiving authorization server has a single
tenant. This requirement is stricter than
{{Section 6.3 of I-D.carleton-workload-authz-grant}}, which permits the
claim to be omitted, and
{{Section 3.1 of I-D.ietf-oauth-identity-assertion-authz-grant}}, which
uses it only for multi-tenant recipients.

The following is an example of the claims that select the registration
in {{configuration}}. The other claims of the grant are omitted:

~~~ json
{
  "iss": "https://build.example",
  "org_id": "84729361",
  "aud": "https://as.payroll.example",
  "aud_tenant": "P42"
}
~~~

## Grant Validation {#validation}

Before issuing an access token, the receiving authorization server
applies all checks in {{Section 6 of I-D.carleton-workload-authz-grant}}
and the following rules. It does not treat routing hints supplied by the
caller as evidence of either tenant.

1. The receiving authorization server verifies that it is the audience
   of the grant. It verifies the signed issuer and, for a shared issuer,
   the exact registered selector claim and value.
2. The receiving authorization server MUST reject a grant that does not
   contain the `aud_tenant` claim, even if only one registration matches
   the source. The signed `aud_tenant` value MUST match the tenant of
   the requested resource and any tenant that the receiving
   authorization server selects independently.
3. The receiving authorization server MUST find exactly one active
   registration for the source and target. If the match is missing,
   conflicting, or ambiguous, it returns the `invalid_grant` error code.
   It evaluates permissions only in that tenant and MUST NOT retry a
   failed grant against another tenant's registration.

For example, the receiving authorization server rejects the grant shown
above for a resource in Payroll tenant `P99`, even if `B9` also has a
registration for `P99`.

## Application Tenant Identifiers

A grant identifies the recipient by its `aud` and `aud_tenant` claims
and does not contain the application origin. The receiving authorization
server MUST ensure that each `aud_tenant` value identifies exactly one
application tenant under its issuer identifier, across all application
origins. It MUST NOT reassign that value to another tenant, even after
the removal of every registration that uses it. Applications that share
an authorization server can use distinct tenant identifiers or separate
issuer identifiers.

# Registration Management

Each provider can disable a registration locally ({{Section 11.4 of
TENANT-CONNECTION}}). The publisher stops issuing grants for a
registration that it disables. The receiving authorization server MUST
check the status of the registration for every grant and reject grants
for registrations that the application has disabled. Other registrations
and SSO configurations are unaffected.

A provider MUST NOT reactivate a disabled registration automatically.
Replacement of a disabled registration requires an explicit decision to
lift the local prohibition ({{Section 11.5 of TENANT-CONNECTION}}) and a
new setup ({{registration}}).

To replace a registration at commit, the client, authorization details,
issuer, issuer tenancy, selector (if any), and receiving authorization
server MUST all remain unchanged. Otherwise, the registration is removed
first. This rule applies to both active and disabled registrations.

The application MUST reject a registration if a grant could also match
another active or disabled registration, other than the registration
being replaced.

# Security Considerations

The security considerations of {{TENANT-CONNECTION}} and
{{I-D.carleton-workload-authz-grant}} apply. In particular,
{{Section 14 of TENANT-CONNECTION}} applies to metadata retrieval and
key rotation.

## Registration by the Wrong Organization

{{Section 10 of I-D.carleton-workload-authz-grant}} describes the risk
of a registration created by the wrong organization. Independent tenant
verification ({{verification}}) addresses that risk.

## Security Boundaries within a Customer

Tenant verification shows only that both tenants belong to one customer.
A customer can contain several security boundaries, such as development
and production environments, subsidiaries, or separately administered
units. Workload trust lets the receiving authorization server accept
grants from agents in the workload tenant without user interaction,
subject to its authorization policy. Connecting the wrong boundary can
therefore expose resources without any user noticing. For this reason,
each provider authorizes the specific pair of tenants and can require
evidence of the permitted assignment.

## Use of Setup Credentials and Other Assertions

The receiving authorization server uses only the registered issuer,
selector, and key source to validate grants. The application never
forwards the access token issued for setup to the receiving
authorization server. A workload registration conveys no authority to
issue user grants.

A connection assertion ({{Section 10 of TENANT-CONNECTION}}) allows a
provider to read the registration and is not a workload grant. The
receiving authorization server MUST NOT issue a workload access token
for one.

## Revocation

After a registration is disabled, the peer can continue to accept
outstanding grants until they expire. Access tokens, sessions, and
credentials remain subject to their own expiration and revocation rules.
Operators are advised to coordinate emergency removal directly with the
peer.

# Privacy Considerations

Tenant identifiers can be used to correlate organizations across
systems. Providers use opaque identifiers and store only the assignment
needed for matching. Registration does not require lists of workloads or
the identities of users, and providers do not send them.

# IANA Considerations

## OAuth URI Registration

IANA is requested to register the following URN in the "OAuth URI"
registry established by {{RFC6755}}. Until IANA registers it, the value
is provisional.

{: spacing="compact"}
* URN: `urn:ietf:params:oauth:tenant-connection:workload`
* Common Name: Tenant Connection Authorization for Workload Issuer Trust
* Change Controller: IETF
* Specification Document(s): {{registration}} of this document
