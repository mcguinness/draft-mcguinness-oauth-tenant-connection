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

Acme's workloads run in build tenant `B9`. They need access to Payroll
tenant `P42`. Payroll tenant `P99` uses the same Payroll authorization
server. Identifying `B9` alone cannot tell that authorization server
which Payroll tenant the grant is for.

This profile uses {{TENANT-CONNECTION}} for the registration described
in {{Section 6 of I-D.carleton-workload-authz-grant}}. The workload
identity provider signs the recipient tenant identifier in every grant.
The receiving authorization server checks both tenants and applies its
authorization policy on each exchange. Registration grants no
permissions and creates no workload client or credential.

{::boilerplate bcp14-tagged}

This document uses the terms defined in
{{Section 1.2 of TENANT-CONNECTION}} and the term "workload identity
provider" defined in {{Section 2 of I-D.carleton-workload-authz-grant}}.

# Authorization Request {#registration}

The application operates the OAuth client. The publisher operates the
workload identity provider for its tenant. The receiving authorization
server is the authorization server to which workloads present grants.

For `type` `urn:ietf:params:oauth:tenant-connection:workload`, the
authorization details object MUST contain `authorization_server`
({{Section 3 of TENANT-CONNECTION}}). It identifies the receiving
authorization server.

Payroll requests the following registration for Acme.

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

Each provider MUST independently verify tenant correspondence under
{{Section 5.1 of TENANT-CONNECTION}}. First contact is prohibited,
so each provider needs ownership evidence.

Each provider MUST verify that the administrator is authorized to
establish workload trust between the specified workload and
application tenants. Common ownership alone is insufficient. A
provider MAY require additional evidence of the assignment under
local policy.
A sign-in route establishes neither workload trust nor authority
to approve it.

The application checks before pushing the request. The publisher
returns `access_denied` at authorization if its check fails. Both
providers recheck before committing.

The publisher MUST verify the receiving authorization server as
described in {{Section 8.1 of TENANT-CONNECTION}}.

In the example, the publisher's trusted operator information for Payroll
maps `P42` to the off-origin authorization server
`https://as.payroll.example`.

# Configuration Response

The publisher derives the configuration from its records and the
approved request. The application MUST verify the four identity values
in {{Section 7 of TENANT-CONNECTION}} and bind the configuration to the
requested receiving authorization server. The publisher's `issuer` also
identifies the workload issuer. After confirmation and immediately
before installation, the application MUST repeat the GET and verify that
the result is unchanged. Otherwise the application could install trust in
an issuer that the publisher has just withdrawn.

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

The response includes the following additional members.

`issuer_tenancy`
: REQUIRED. The string `dedicated` identifies an issuer that signs
  grants only for this tenant and has never signed grants for another
  tenant. All other issuers use `shared`. The client MUST reject
  other values.

`selector`
: REQUIRED for a shared issuer and prohibited for a dedicated issuer.
  The application MUST reject a missing or unexpected selector.
  This object has two REQUIRED string members. `claim` names a signed
  top-level claim whose values the publisher assigns. `value` is the
  exact claim value for the approved tenant.

In the example, `org_id` has the immutable value `84729361` for `B9`. A
mutable organization name is unsuitable.
{{Section 6.3 of I-D.carleton-workload-authz-grant}} recommends a
dedicated issuer or the `tenant` claim defined in
{{Section 3.1 of I-D.ietf-oauth-identity-assertion-authz-grant}}.

The publisher MUST NOT reassign a selector value to another
tenant under the same issuer and claim. It MUST NOT use a dedicated
issuer for another tenant, even after removal of all registrations
that rely on it.

# Grant Validation

Each registration binds a source to a target. Store these values
together.

* For the source, store the verified workload issuer, `jwks_uri` from
  its authorization server metadata, workload tenant, and selector if
  shared.
* For the target, store the receiving authorization server issuer and
  the exact application tenant.

The workload identity provider MUST include the approved application
tenant as `aud_tenant` in every signed grant for the registration, even
for a single-tenant receiving authorization server.
{{Section 6.3 of I-D.carleton-workload-authz-grant}} permits omitting
this claim.
{{Section 3.1 of I-D.ietf-oauth-identity-assertion-authz-grant}} uses it
only for multi-tenant recipients.

Before issuing an access token, the receiving authorization server
applies all checks in {{Section 6 of I-D.carleton-workload-authz-grant}}
and the following rules. It ignores caller-supplied routing hints as
evidence of either tenant.

1. **Audience and source.** Require the intended receiving authorization
   server as audience. Check the signed issuer and, for a shared issuer,
   the exact registered selector claim and value.
2. **Target.** The receiving authorization server MUST reject a grant
   without `aud_tenant`, even if only one registration matches the
   source. The signed `aud_tenant` MUST match the tenant of the
   requested resource and any tenant the receiving authorization
   server selects independently.
3. **Registration.** The receiving authorization server MUST find
   exactly one active registration for the source and target. It rejects
   missing, conflicting, or ambiguous matches with `invalid_grant`. It
   evaluates permissions only in that tenant and MUST NOT retry a failed
   grant against another tenant's registration.

The following excerpt shows the claims that select the example
registration. Other grant claims are omitted.

~~~ json
{
  "iss": "https://build.example",
  "org_id": "84729361",
  "aud": "https://as.payroll.example",
  "aud_tenant": "P42"
}
~~~

The receiving authorization server rejects this grant for a resource in
`P99`, even if `B9` also has a registration for `P99`.

A grant identifies the recipient by audience and `aud_tenant`. It omits
the application origin. The receiving authorization server MUST ensure
that each `aud_tenant` value identifies exactly one application tenant
under its issuer identifier across all application origins. It MUST NOT
reassign that value to another tenant, even after removal of every
registration that uses it. Applications sharing an authorization server
can use distinct tenant identifiers or separate authorization server
issuer identifiers.

# Registration Management

Disabling a registration suspends it locally
({{Section 10 of TENANT-CONNECTION}}). The publisher stops issuing
grants for a registration it disables. The application's receiving
authorization server MUST check registration status on every grant and
reject grants for registrations the application disables. Other
registrations and sign-in routes are unaffected.

A provider MUST NOT resume a suspended registration automatically.
Replacement requires an explicit decision to lift the local
prohibition and a new setup under {{registration}}.

To replace the registration at commit, the client, authorization
details, issuer, issuer tenancy, selector (if any), and receiving
authorization server MUST all remain unchanged. Otherwise, remove the
registration first. The application MUST reject a registration if a
grant could also match another active or suspended registration. Exclude
only the registration being replaced.

# Security Considerations

{{Section 10 of I-D.carleton-workload-authz-grant}} notes the risk
of a registration created by the wrong organization. Independent
tenant verification addresses that risk.

Tenant verification shows only that both tenants belong to one customer.
A customer can contain several security boundaries, such as development
and production environments, subsidiaries, or separately administered
units. Workload trust lets the receiving authorization server accept
grants from agents in the workload tenant without user interaction,
subject to its authorization policy. Connecting the wrong boundary can
therefore expose resources without any user noticing. Each provider
authorizes the specific pair of tenants ({{registration}}) and can
require evidence of the permitted assignment.

Pin the issuer, selector, and key source. Apply
{{Section 11 of TENANT-CONNECTION}} to metadata retrieval and key
rotation. Never forward the setup access token to the receiving
authorization server. A workload registration grants no authority to
issue user grants.

A connection assertion ({{Section 8 of TENANT-CONNECTION}}) lets the
providers read the registration. It is not a workload grant. The
receiving authorization server MUST NOT issue a workload access token
for one.

The peer can continue to accept outstanding grants until expiration.
Access tokens, sessions, and credentials retain their own expiration
and revocation rules. Coordinate emergency removal directly with
the peer.

# Privacy Considerations

Tenant identifiers can correlate organizations across systems. Use
opaque identifiers and store only the assignment needed for matching.
Do not send workload lists or user identities during registration.

# IANA Considerations

IANA is requested to register the following URN in the "OAuth URI"
registry established by {{RFC6755}}. Until IANA registers it, the
value is provisional.

* URN: `urn:ietf:params:oauth:tenant-connection:workload`
* Common Name: Tenant Connection Authorization for Workload Issuer Trust
* Change Controller: IETF
* Specification Document: {{registration}} of this document
