---
title: "Workload Issuer Trust with Tenant Pairing"
abbrev: "Paired Workload Issuers"
category: std
docname: draft-mcguinness-tenant-pairing-workload-latest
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
  PAIRING:
    title: "OAuth 2.0 Tenant Pairing"
    target: "https://datatracker.ietf.org/doc/draft-mcguinness-tenant-pairing/"
    seriesinfo:
      Internet-Draft: draft-mcguinness-tenant-pairing-latest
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

Acme's workloads run in build tenant B9. Acme wants to authorize them
at Payroll tenant P42. Payroll tenant P99 uses the same authorization
server (AS). The source selector tells Payroll which workload tenant
the grant represents. It cannot say whether the grant is intended for
P42 or P99.

This profile supplies the registration described in Section 6 of
{{I-D.carleton-workload-authz-grant}}. It requires a signed recipient
tenant in every grant, which the receiving AS verifies. Workload grant
validation and authorization policy still apply to every exchange.

{::boilerplate bcp14-tagged}

# Authorization Request {#registration}

The application acts as the OAuth client and the workload provider as
the publisher. Each provider MUST independently verify tenant
correspondence under Section 5.1 of {{PAIRING}}. First contact is
not permitted.

Each provider MUST verify that the administrator is authorized to
establish workload trust between the specified workload tenant and
application tenant. Common ownership alone is insufficient. A provider
MAY require additional evidence of the permitted assignment under
local policy. A sign-in route never establishes workload trust or the
authority to approve it.

The application checks before pushing the request. The publisher
denies authorization with `access_denied` if its check fails. Both
recheck before committing.

The authorization details type
`urn:ietf:params:oauth:tenant-pairing:workload` adds one
REQUIRED string, `authorization_server`. Its value is the exact HTTPS
issuer identifier of the authorization server that receives the
grants. Payroll requests the following registration for Acme.

~~~ json
[
  {
    "type":
      "urn:ietf:params:oauth:tenant-pairing:workload",
    "tenant": "B9",
    "aud_tenant": "P42",
    "authorization_server": "https://as.payroll.example"
  }
]
~~~

The publisher MUST verify that the application designated this server
for the specified tenant. An off-origin server requires a trusted
mapping or independent confirmation of the application, tenant and
server with a previously verified customer contact. That confirmation
establishes only the server designation, not tenant correspondence,
which still requires independent verification under Section 5.1 of
{{PAIRING}}. In the example, `https://as.payroll.example` is
off-origin. The publisher's trusted operator information for Payroll
maps tenant `P42` to that server.

# Configuration Response

The publisher derives the result from its own records and the approved
request. The application MUST verify the four identity values in
Section 7 of {{PAIRING}} and bind the result to the requested
receiving authorization server. The `issuer` member also identifies
the workload issuer.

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

This profile defines the following additional members.

`issuer_tenancy`
: REQUIRED. The string `dedicated` denotes an issuer that signs
  grants only for this tenant and has never signed them for another
  tenant. The string `shared` denotes any other issuer. The client
  MUST reject other values.

`selector`
: REQUIRED for a shared issuer and prohibited for a dedicated
  issuer. This object contains two REQUIRED strings: `claim`
  names a signed top-level claim whose values the provider assigns,
  such as an immutable organization identifier, and `value` is its
  exact value for the approved tenant. A mutable organization name
  is unsuitable. The application MUST reject a missing or unexpected
  selector.

In the example, `org_id` identifies build tenant `B9`. Section 6.3 of
{{I-D.carleton-workload-authz-grant}} recommends a dedicated issuer or
the `tenant` claim defined in Section 3.1 of
{{I-D.ietf-oauth-identity-assertion-authz-grant}}.

The provider MUST NOT reassign a selector value to another tenant
under the same issuer and claim. It MUST NOT use an issuer dedicated
to one tenant for any other tenant, even after every registration
relying on it is removed.

# Grant Validation

Store the verified workload issuer, `jwks_uri` from its AS metadata,
source tenant and selector if shared, receiving AS issuer and exact
application tenant, the target. Keep the selector and target bound to
this one registration. Registration creates no workload client or
credential and grants no permissions.

Apply all validation checks of Section 6 of
{{I-D.carleton-workload-authz-grant}} before issuing an access token.
In addition, the following rules apply.

1. Require the intended receiving AS as audience. Check the signed
   issuer and, for a shared workload issuer, the exact approved
   selector claim and value. Ignore caller-supplied routing hints
   as evidence of either tenant.
2. The workload provider MUST include the approved application tenant
   as the `aud_tenant` claim (Section 3.1 of
   {{I-D.ietf-oauth-identity-assertion-authz-grant}}) in every signed
   grant for this registration, even when the receiving AS serves one
   tenant. This tightens Section 6.3 of
   {{I-D.carleton-workload-authz-grant}}, which does not require the
   claim, and departs from Section 3.1 of
   {{I-D.ietf-oauth-identity-assertion-authz-grant}}, which includes
   it only for a multi-tenant recipient.
3. The receiving AS MUST reject a grant without `aud_tenant`, even if
   only one registration matches the source. The signed `aud_tenant`
   is the target. It MUST match the tenant of the requested resource
   and any tenant the AS selects independently.
4. The AS MUST find exactly one active registration for the source
   and target. It rejects missing, conflicting or ambiguous matches
   with `invalid_grant`. It evaluates permissions only in that tenant.
   It MUST NOT retry a failed grant against another tenant's
   registration.

For example, the following excerpt shows the claims used to select the
registration above. Other grant claims are omitted.

~~~ json
{
  "iss": "https://build.example",
  "org_id": "84729361",
  "aud": "https://as.payroll.example",
  "aud_tenant": "P42"
}
~~~

The receiving AS rejects this grant for a resource in `P99`, even if
the same source also has a registration for `P99`.

A grant carries the receiving AS as audience and `aud_tenant`, but
not the application origin. The receiving AS MUST therefore ensure
that each `aud_tenant` value identifies exactly one application tenant
under its issuer identifier, even when it serves several application
origins. It MUST NOT reassign that value to another application
tenant, even after every registration using it is removed. A receiving
AS shared by several applications can meet this with distinct tenant
identifiers or with a separate issuer identifier for each application.

# Registration Management

Disabling a registration suspends that assignment locally (Section 9
of {{PAIRING}}). The publisher stops issuing grants for a registration
it disables. The application's receiving AS MUST check registration
status when validating each grant and reject grants for a
registration the application disables. Other registrations and
sign-in routes are unaffected.

A provider MUST NOT resume a suspended registration automatically.
Replacement requires an explicit decision to lift the local
prohibition and a new setup under {{registration}}. For replacement
at commit, the client, authorization details, issuer, issuer tenancy,
selector (if any) and receiving server MUST all be unchanged. A change
requires prior removal of the registration. The application MUST reject a
registration if a grant could also match any other active or
suspended registration, excluding only the one being replaced.

# Security Considerations

Tenant verification shows only that both tenants belong to one
customer. A customer can contain several security boundaries, such as
development and production environments, subsidiaries or separately
administered units. Workload trust lets the receiving AS accept grants
from agents in the workload tenant without user interaction, subject
to its authorization policy. Connecting the wrong boundary can
therefore expose resources without any user noticing. Each provider
authorizes the specific pair of tenants ({{registration}}) and can
require evidence of the permitted assignment. Section 10 of
{{I-D.carleton-workload-authz-grant}} notes the related risk of a
registration created by the wrong organization, which tenant
verification addresses.

The peer can continue to accept outstanding grants until expiry.
Access tokens, sessions and credentials retain their own expiry and
revocation rules. Coordinate emergency removal directly with the peer.

Pin the issuer, selector and key source. Apply Section 10 of
{{PAIRING}} to metadata retrieval and key rotation. Never forward the
setup access token to the receiving AS. A workload registration grants
no authority to issue user grants.

# Privacy Considerations

Tenant identifiers can correlate organizations across systems. Use
opaque identifiers and store only the assignment needed for matching.
Do not send workload lists or user identities during registration.

# IANA Considerations

IANA is requested to register the following URN in the "OAuth URI"
registry established by {{RFC6755}}. Until IANA registers it, the
value is provisional.

* URN: `urn:ietf:params:oauth:tenant-pairing:workload`
* Common Name: Tenant Pairing for Workload Issuer Trust
* Change Controller: IETF
* Specification Document: {{registration}} of this document
