---
title: "Initial Sign-In with Tenant Pairing"
abbrev: "Initial Sign-In"
category: info
docname: draft-mcguinness-tenant-pairing-signin-latest
submissiontype: independent
number:
date:
v: 3
workgroup: "TBD Working Group"
keyword:
 - federation
 - SAML
 - OpenID Connect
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
  OIDC-ENTERPRISE:
    title: "OpenID Connect Enterprise Extensions 1.0 - draft 01"
    target: "https://openid.net/specs/openid-connect-enterprise-extensions-1_0.html"
    author:
      - ins: D. Hardt
      - ins: K. McGuinness
    date: false
  OIDC-CORE:
    title: "OpenID Connect Core 1.0 incorporating errata set 2"
    target: "https://openid.net/specs/openid-connect-core-1_0.html"
    author:
      - ins: N. Sakimura
      - ins: J. Bradley
      - ins: M.B. Jones
      - ins: B. de Medeiros
      - ins: C. Mortimore
    date: false
  OIDC-DISCOVERY:
    title: "OpenID Connect Discovery 1.0 incorporating errata set 2"
    target: "https://openid.net/specs/openid-connect-discovery-1_0.html"
    author:
      - ins: N. Sakimura
      - ins: J. Bradley
      - ins: M.B. Jones
      - ins: E. Jay
    date: false
  SAML2-CORE:
    title: "Assertions and Protocols for the OASIS Security Assertion Markup Language (SAML) V2.0"
    target: "https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf"
    author:
      - org: OASIS
    date: 2005
  SAML2-METADATA:
    title: "Metadata for the OASIS Security Assertion Markup Language (SAML) V2.0"
    target: "https://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf"
    author:
      - org: OASIS
    date: 2005

--- abstract

This profile defines two ways to set up initial sign-in for paired
tenants not yet connected by a sign-in route. Each requires separate
authorization for SAML 2.0 or OpenID Connect. Existing accounts remain
under the application's control.

--- middle

# Introduction

Acme has paired Payroll tenant P42 with identity provider tenant A17
under {{PAIRING}}. Payroll can now request sign-in for those tenants.
The pairing identifies the parties. An administrator at each party
must still have authority to approve the chosen sign-in method.
This profile applies only while no sign-in route connects the two
tenants. Moving or adding to an existing route, and the continuity of
existing accounts, are left to a separate migration specification.

{::boilerplate bcp14-tagged}

# Authorization

Use the OAuth exchange of {{PAIRING}} on an active pairing, with its
checks, or with the pairing proposed in the same request (Section 6.1
of {{PAIRING}}).
Payroll is the application and the publisher is the identity provider.
Both parties MUST authenticate the administrator afresh, verify current
sign-in administration rights and match the authenticated client,
application origin, issuer and both tenant identifiers to the pairing.

The authorization detail type is the following prefix followed by
the operation name.

~~~
https://mcguinness.github.io/tenant-pairing/pair/
~~~

| Operation | Additional request members | Complete result |
| --- | --- | --- |
| `saml` | `sp_entity_id`, `sp_metadata_uri` | `idp_entity_id`, `idp_metadata_uri` |
| `oidc` | None | `issuer` |

Reject missing, extra or changed terms. The publisher commits its
approved profile change at redemption. Payroll installs only after
the confirmed read and final re-read in {{PAIRING}}. Treat an
identical approved retry as the same profile configuration.
Recheck the active pairing, authority, client metadata and conflicts
before each commit.

A sign-in route is any SAML or OpenID Connect configuration that a
party's own records hold between its tenant and the peer's tenant,
however it was created and whether in use or temporarily suspended.
Password sign-in is not a route. A party matches routes to the pair by
the peer tenant or peer entity identifiers it recorded. Each party MUST
refuse either operation while such a route exists. The only exception
is a configuration that this profile committed for the same pair,
client and terms, which a request with identical terms reuses (Section
7 of {{PAIRING}}). The application checks before PAR. The publisher
checks at approval, after verifying the tenant, and denies with
`access_denied`, so that PAR reveals nothing about its routes. Both
check again before committing, where a route found then invalidates
the grant (`invalid_grant`). A route of its tenant whose peer a party
cannot identify counts as one for this pair unless that party's
administrator confirms otherwise, before PAR at the application and at
approval at the publisher. A configuration that the publisher committed
but the application never installed blocks any request with other
terms until the publisher's administrator removes it. A route
between either
tenant and a third tenant does not block the operation. Neither
operation changes how an existing account is identified.

# Initial Sign-In

Neither initial operation grants authority over existing accounts.
A new sign-in relationship MUST NOT by itself authorize linking an
identity to an account that already exists at the application. Link such
an account only on independently verified account ownership, an
explicit assignment by an application administrator authorized to
manage identity bindings for that account or an existing trusted
identity mapping. Section 5.7 of {{OIDC-CORE}} forbids
using claims such as `email` as unique identifiers, since they carry no guarantee of
stability or uniqueness. Treat email addresses in SAML assertions the
same way.

Establishing a sign-in relationship does not by itself authorize
creating application accounts or assigning application privileges.
Both require independent application policy.

## First Sign-In with SAML {#saml}

These examples show decoded authorization details followed by the
corresponding resource response. Payroll is the SAML service provider. Its
OAuth client identifier is distinct from its SAML entity identifier.

~~~ json
[
  {
    "type":
      "https://mcguinness.github.io/tenant-pairing/pair/saml",
    "tenant": "A17",
    "aud_tenant": "P42",
    "sp_entity_id": "https://payroll.example/sp/P42",
    "sp_metadata_uri": "https://payroll.example/md/P42"
  }
]
~~~

~~~ json
{
  "idp_entity_id": "https://login.example/saml/A17",
  "idp_metadata_uri": "https://login.example/md/A17"
}
~~~

Each party MUST validate the peer's HTTPS metadata, select exactly
the named entity and role ({{SAML2-METADATA}}) and verify its keys,
identifiers and endpoints for that operator and tenant ({{PAIRING}}).
Require an independently trusted federation record or verified
mapping for off-origin or non-HTTPS entity identifiers. The origin is
the verified setup AS issuer's for the identity provider and the
client's for the service provider. Copying another entity's
certificate cannot establish this binding.

The publisher registers the exact HTTPS assertion consumer service
locations for the service provider. Payroll records the identity
provider and its signing keys. Both save the verified operators,
tenants, AS issuer and client binding for future use. At sign-in
validate assertions under {{SAML2-CORE}}. Require a unique tenant
match on issuer, service provider audience and actual receiving
location matching the validated recipient.

For a new pair, Payroll can request the pairing and SAML sign-in
together. The request holds the pairing object and then the `saml`
object.

~~~ json
[
  {
    "type": "https://mcguinness.github.io/tenant-pairing/pair",
    "tenant": "A17",
    "aud_tenant": "P42"
  },
  {
    "type":
      "https://mcguinness.github.io/tenant-pairing/pair/saml",
    "tenant": "A17",
    "aud_tenant": "P42",
    "sp_entity_id": "https://payroll.example/sp/P42",
    "sp_metadata_uri": "https://payroll.example/md/P42"
  }
]
~~~

The protected result holds the pairing result and then the `saml`
result.

~~~ json
[
  {
    "application": "https://payroll.example",
    "aud_tenant": "P42",
    "issuer": "https://login.example",
    "tenant": "A17"
  },
  {
    "idp_entity_id": "https://login.example/saml/A17",
    "idp_metadata_uri": "https://login.example/md/A17"
  }
]
~~~

## OpenID Connect {#oidc}

The `oidc` operation enables sign-in for the authenticated client
and approved tenant. The request and protected result are shown below.

~~~ json
[
  {
    "type": "https://mcguinness.github.io/tenant-pairing/pair/oidc",
    "tenant": "A17",
    "aud_tenant": "P42"
  }
]
~~~

~~~ json
{
  "issuer": "https://login.example"
}
~~~

The client MUST have distinct registered callbacks for setup and
sign-in. Use the authorization code flow with PKCE and client
authentication for sign-in. The returned `issuer` MUST equal the
verified setup AS issuer. Validate discovery and ID Tokens under
{{OIDC-DISCOVERY}} and {{OIDC-CORE}}. Every sign-in ID Token MUST
contain the stable `tenant` claim of Section 2.2 of {{OIDC-ENTERPRISE}}
equal to the `tenant` member. Reject missing, generic or mismatched
values. Issuer, client ID and tenant MUST identify one connection.

# Disablement

Disabling the pairing blocks further setup locally. Discard pending
changes. Installed sign-in routes, sessions and credentials remain
subject to their own lifecycle. Removing a sign-in route leaves the
pairing in place.

# Security Considerations

Apply the destination, key refresh and XML protections of {{PAIRING}}.
Never verify OAuth tokens with a SAML certificate. Refuse configurations
that would make tenant selection ambiguous, including when another
sign-in route is temporarily suspended.

# Privacy Considerations

The setup exchange needs no user identifiers. Limit disclosure of
tenant identifiers and sign-in endpoints to the parties administering
the connection.

# IANA Considerations

This document requests no IANA actions.

--- back
