---
title: "Initial Sign-In with Tenant Pairing"
abbrev: "Initial Sign-In"
category: std
docname: draft-mcguinness-tenant-pairing-signin-latest
submissiontype: IETF
number:
date:
v: 3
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

informative:
  RFC6755:

--- abstract

This document defines OAuth 2.0 authorization details types for
configuring initial sign-in using SAML 2.0 or OpenID Connect with
Tenant Pairing.

--- middle

# Introduction

The application acts as the OAuth client and the publisher is the
identity provider. The client requests sign-in for an existing pairing
or requests pairing and sign-in together. Appendix A of {{PAIRING}}
illustrates the combined request.

This profile applies only to the first sign-in route between two
tenants. Migration and account continuity are outside its scope.

{::boilerplate bcp14-tagged}

# Authorization Requirements

Both providers MUST authenticate the administrator afresh and verify
authority to configure sign-in (Section 5.2 of {{PAIRING}}). The
administrator chooses one sign-in method, SAML or OpenID Connect.

A sign-in route is a SAML or OpenID Connect configuration for the two
tenants, including manual configurations and routes temporarily
disabled for use. A password login is not a sign-in route.

Each provider MUST reject setup if a route already connects the
tenants. The sole exception is an identical retry of a route committed
by this profile (Section 9 of {{PAIRING}}). A provider uses its
recorded tenant and entity identifiers to identify the peer. If they
are inconclusive, the route counts as a match unless the local
administrator confirms that it belongs to another tenant. A route
between either tenant and a third tenant does not by itself block
setup.

The application checks before pushing the request. The publisher
checks at authorization (`access_denied`). Both check again before
committing: the publisher at code redemption, returning
`invalid_grant` if it finds a blocking route, and the application
before installing. The identical-retry exception applies at each of
these checks. A route committed only at the publisher still blocks a
request with different terms.

# SAML 2.0 Sign-In {#saml}

The authorization details type
`urn:ietf:params:oauth:tenant-pairing:saml` requires two
additional strings, `sp_entity_id` and `sp_metadata_uri`. They
identify the SAML service provider and its HTTPS metadata document.
The configuration endpoint returns `idp_entity_id` and
`idp_metadata_uri` for the identity provider. Both are REQUIRED.

The following example shows the decoded request parameter and the
result for an existing pairing.

~~~ json
[
  {
    "type":
      "urn:ietf:params:oauth:tenant-pairing:saml",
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

Each provider MUST verify the peer's metadata, select exactly the
named entity and role ({{SAML2-METADATA}}) and verify the keys,
identifiers and endpoints for the operator and tenant (Section 10.1 of
{{PAIRING}}). An off-origin or non-HTTPS entity identifier requires an
independently trusted federation record or verified mapping. The
reference origins are the application origin for the service provider
and the issuer's origin for the identity provider.

The identity provider registers the exact HTTPS assertion consumer
service locations. The application records the identity provider and
signing keys. Both retain the approved tenants and operators. The
application MUST validate assertions under {{SAML2-CORE}} and identify
exactly one tenant by issuer, service provider audience and receiving
location matching the validated recipient.

# OpenID Connect Sign-In {#oidc}

The authorization details type
`urn:ietf:params:oauth:tenant-pairing:oidc` has no
additional members. It enables sign-in for the authenticated client.
The result contains one REQUIRED string, `issuer`.

~~~ json
[
  {
    "type": "urn:ietf:params:oauth:tenant-pairing:oidc",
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
verified issuer used for setup. Validate discovery and ID Tokens under
{{OIDC-DISCOVERY}} and {{OIDC-CORE}}. Every sign-in ID Token MUST
contain the stable `tenant` claim of Section 2.2 of
{{OIDC-ENTERPRISE}} equal to the `tenant` member. Reject missing,
generic or mismatched values. Issuer, client ID and tenant MUST
identify one connection.

# Disablement

Disabling the pairing blocks further setup locally. Discard pending
changes. Installed sign-in routes, sessions and credentials remain
subject to their own lifecycle. Removing a sign-in route leaves the
pairing in place.

# Security Considerations

The metadata and request protections in Section 10 of {{PAIRING}}
apply, including on refresh. Key rotation MUST NOT change approved
entity identifiers, assertion consumer service locations or redirect
URIs. A SAML certificate MUST NOT be used to verify OAuth tokens.

The application MUST reject configurations for which one assertion or
ID Token could select multiple routes. Include temporarily disabled
routes in this check.

A new route MUST NOT by itself authorize linking an existing account.
An attacker could otherwise claim an account by asserting the same
email address (Section 5.7 of {{OIDC-CORE}}). Linking requires proof
of ownership, an assignment by an application administrator
authorized to manage that account's identity bindings, or a previously
verified binding of this provider's subject to that account in the
tenant. Account creation and privileges require independent policy.
Setting up a route never changes how an existing account is
identified. Only linking under the rules above adds a binding.

# Privacy Considerations

The setup exchange needs no user identifiers. Limit disclosure of
tenant identifiers and sign-in endpoints to the parties administering
the connection.

# IANA Considerations

IANA is requested to register the following URNs in the "OAuth URI"
registry established by {{RFC6755}}. Until IANA registers them, the
values are provisional.

* URN: `urn:ietf:params:oauth:tenant-pairing:saml`
* Common Name: Tenant Pairing for SAML Sign-In
* Change Controller: IETF
* Specification Document: {{saml}} of this document

* URN: `urn:ietf:params:oauth:tenant-pairing:oidc`
* Common Name: Tenant Pairing for OpenID Connect Sign-In
* Change Controller: IETF
* Specification Document: {{oidc}} of this document

--- back
