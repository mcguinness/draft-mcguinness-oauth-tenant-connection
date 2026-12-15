---
title: "Workload Issuer Trust with Tenant Pairing"
abbrev: "Paired Workload Issuers"
category: info
docname: draft-mcguinness-tenant-pairing-workload-latest
submissiontype: independent
number:
date:
v: 3
workgroup: "TBD Working Group"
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
    target: "https://mcguinness.github.io/draft-mcguinness-tenant-pairing/draft-mcguinness-tenant-pairing.html"
    author:
      - ins: K. McGuinness
    date: false
  I-D.carleton-workload-authz-grant:
  I-D.ietf-oauth-identity-assertion-authz-grant:

--- abstract

This profile authorizes one workload issuer registration for one
recipient tenant. It describes how an authorization server serving
multiple tenants checks the intended recipient before issuing a token.

--- middle

# Introduction

Acme's workloads run in build tenant B9. Acme wants to authorize
them at Payroll tenant P42. Payroll tenant P99 uses the same
authorization server (AS). The source selector tells Payroll which
workload tenant the grant represents. It cannot say whether the grant
is intended for P42 or P99.

This profile supplies the registration described in Section 6 of
{{I-D.carleton-workload-authz-grant}}. It adds recipient verification
for deployments sharing an AS issuer. Workload grant validation and
authorization policy still apply to every exchange.

{::boilerplate bcp14-tagged}

# Approve One Registration {#registration}

Use the OAuth flow in {{PAIRING}} with the application as client and
the workload provider as publisher. Require one active pairing for the exact
qualified tenants, or a pairing proposed in the same request (Section
6.1 of {{PAIRING}}). The example pairs `https://payroll.example`
tenant P42 with
`https://build.example` tenant B9. A pairing with a
different workforce provider cannot authorize this operation.
Require independently verified onboarding or federation evidence
covering this assignment at both parties. First-contact evidence
alone never suffices. Reuse qualifying evidence on file.
Require specific authority to configure workload trust on both sides.
At PAR reject a workload object that has neither an active pairing
nor a pairing proposal in the same request. If either party lacks the
stronger
assignment evidence, the application stops before requesting trust
or the publisher denies authorization with `access_denied` as applicable.

The application requests the following single authorization detail.
The extra required member names the receiving AS.

~~~ json
[
  {
    "type":
      "https://mcguinness.github.io/tenant-pairing/pair/workload",
    "tenant": "B9",
    "aud_tenant": "P42",
    "authorization_server": "https://as.payroll.example"
  }
]
~~~

Here `authorization_server` is Payroll's exact HTTPS
AS issuer for workload grants. It is distinct from the publisher's
setup token audience. The publisher MUST verify that server for
the application and tenant. For a different origin, require an
existing trusted mapping or independent confirmation of the three
values with a known customer contact.

The publisher verifies the recipient assignment and exact pair before
approval and again at commit. Return the following result only through
the protected resource. The application validates both reads and
installs under the original pair and receiving AS only.

~~~ json
{
  "issuer": "https://build.example",
  "issuer_tenancy": "shared",
  "selector": {"claim": "org_id", "value": "84729361"}
}
~~~

Only the workload provider can approve this service. Its returned
`issuer` MUST equal the verified setup AS issuer. The publisher derives
the workload assignment from its own authenticated record for `tenant`.
Set `issuer_tenancy` to `dedicated` when the issuer signs only for that
tenant's workloads and to `shared` otherwise. For `shared` include
`selector` with `claim` naming a top-level claim and `value` its exact
string value. Use a claim whose values the provider assigns and never
reassigns, such as an immutable organization identifier. A mutable
organization name is unsuitable unless the provider guarantees it is
never reassigned. Section 6.3 of {{I-D.carleton-workload-authz-grant}}
recommends a dedicated issuer and, where one is not possible, the
`tenant` claim (Section 3.1 of
{{I-D.ietf-oauth-identity-assertion-authz-grant}}). For `dedicated`,
omit `selector`. The application MUST reject missing or unknown
`issuer_tenancy` values, a `shared` result without `selector` or a `dedicated` result
with one. A provider MUST NOT start signing for a second tenant under an
issuer still trusted as `dedicated`. Use a distinct issuer unless every
relying AS has confirmed removal of the dedicated registration. A
provider MUST NOT assign a selector value it has confirmed for one
tenant to another tenant under the same issuer and claim.

In this example the build platform confirms that its workloads
with `org_id` equal to `84729361` belong to Payroll tenant `P42`. A
directory suggestion cannot reserve this mapping. The workload
provider's tenant identifier and selector value need not coincide. The
build platform already holds a trusted mapping of Payroll's AS
`https://as.payroll.example`.

# Redeeming a Grant

Store the verified workload issuer, `jwks_uri` from its AS metadata,
source tenant and selector if shared, receiving AS issuer and exact
application tenant. Keep the selector and target bound to this one
registration. Registration creates no workload client or credential
and grants no permissions.

Apply all validation and replay checks of Section 6 of
{{I-D.carleton-workload-authz-grant}} before issuing an access token.
In addition, the following rules apply.

1. Require the intended receiving AS as audience. Check the signed
   issuer and, for a shared workload issuer, the exact approved
   selector claim and value. Ignore caller-supplied routing hints
   as evidence of either tenant.
2. When the receiving AS issuer serves multiple tenants, the workload
   provider MUST include the intended `aud_tenant` in the signed
   grant. The AS MUST reject a missing or mismatched value, even
   if only one matching source is registered. This tightens the
   optional target in Section 6.3 of that specification. A dedicated
   AS can infer its sole tenant. If supplied, `aud_tenant` MUST match.
3. Require exactly one active registration for that source and
   recipient. Any independently selected target, including the tenant
   of a requested resource, MUST match it. Reject a missing target
   on a shared AS and ambiguous or conflicting grants with `invalid_grant`.
   Evaluate workload identity, resources and permissions only inside that tenant. Never retry
   against another tenant on failure.

With the sample registration, a valid grant for P42 can reach local
policy evaluation. A grant for P99 cannot use that registration. Even if
B9 also has a separate registration for P99, presenting the P42 grant
to P99 cannot issue a token there. The AS must enforce this on every
redemption regardless of who authorized setup.

# Security Considerations

On local pairing disablement reject pending setup and suspend use of
all workload registrations depending on it. Check local status at
redemption. Require fresh registration approval before resuming.
On local disablement the publisher stops issuing grants for that
assignment.
Outstanding grants can remain acceptable at a peer unaware of the
change until expiry. Previously issued access tokens, sessions and
other credentials retain their own expiry and revocation rules.
Coordinate emergency removal directly with the peer.

Pin the issuer, selector and key source. Apply the metadata retrieval
protections of {{PAIRING}}. Allow verified key rotation only. Reject
overlapping registrations, including suspended entries. Never forward
a setup token to the workload recipient. Neither sign-in nor workload
registration authorizes cross-application user grants.

# Privacy Considerations

Tenant identifiers can correlate organizations across systems. Use
opaque identifiers and store only the assignment needed for matching.
Do not send workload lists or user identities during registration.

# IANA Considerations

This document requests no IANA actions.
