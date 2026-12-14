---
title: "SAML to OpenID Connect Migration with Tenant Pairing"
abbrev: "Paired SAML Migration"
category: info
docname: draft-mcguinness-tenant-pairing-migration-latest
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
  RFC9493:
  I-D.ietf-oauth-identity-assertion-authz-grant:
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
  SAML-MIGRATION:
    title: "SAML Connection Migration to OpenID Connect"
    target: "https://drafts.aaronpk.com/draft-openid-ipsie-saml-connection-migration/draft-openid-ipsie-saml-connection-migration.html"
    author:
      - ins: A. Parecki
    date: 2026-12-11

informative:
  SAML-SP-MIGRATION:
    title: "OpenID Connect Migration Profile for SAML 2.0 Service Providers"
    target: "https://mcguinness.github.io/connect-saml-profiles/draft-connect-saml-migration-profile.html"
    author:
      - ins: K. McGuinness
    date: false

--- abstract

This profile uses an existing tenant pairing to stage an OpenID
Connect client for a specific SAML connection. It separates approval
of the replacement, read-only testing, cutover and rollback. It also
defines independent operations for enabling initial sign-in.

--- middle

# Introduction

Acme's Payroll tenant P42 and identity provider tenant A17 have an
active pairing under {{PAIRING}}. Payroll can request approval to
replace their SAML connection without pairing again. Pairing identifies
the customer relationship. It proves neither control of the old SAML
connection nor continuity of an individual account.

This document profiles the alternative configuration channel in
Section 12 of {{SAML-MIGRATION}}. The exchange here replaces Sections
4 through 7 of that document for paired deployments. Sections 8 and
10 still apply. Where SAML is the parties' only relationship, use the
migration handshake in that specification. The client and issuer
bindings can also supply administrative evidence for deployments of
{{SAML-SP-MIGRATION}}.

{::boilerplate bcp14-tagged}

# Authorization

Use the OAuth exchange and exact active pairing checks of {{PAIRING}}
for each operation. Payroll is the application and SAML service provider
(SP). The publisher is the identity provider (IdP). Require the pairing's
authenticated client, application origin, issuer and both tenant
identifiers. A different client needs a separate binding decision.
Each operation requires current sign-in administration rights on both
sides. For migration require authority over the named SAML connection
too. Authenticate afresh for initial sign-in as defined in {{PAIRING}}.

The authorization detail type is the following prefix followed by
the operation name.

~~~
https://mcguinness.github.io/tenant-pairing/pair/
~~~

| Operation | Additional request members | Complete result |
| --- | --- | --- |
| `migrate` | `connection` | `issuer` |
| `saml` | `sp_entity_id`, `sp_metadata_uri` | `idp_entity_id`, `idp_metadata_uri` |
| `oidc` | None | `issuer` |

Reject missing, extra or changed terms. The publisher commits its
approved profile change at redemption. The SP installs only after
the confirmed read and final re-read in {{PAIRING}}. Treat an
identical approved retry as the same profile configuration.
Check migration evidence at the SP before PAR and at the IdP on PAR. Recheck the active pairing,
authority, evidence, exact client metadata and conflicts before each
commit. A failed check stops setup. Never fall back to initial sign-in
to recover from failed migration.

# Stage a SAML Replacement {#anchor}

The required `connection` object identifies the existing SAML route.
All members are required strings. The example shows the decoded
authorization details and the protected resource result.

| Member | Value |
| --- | --- |
| `type` | `saml2` |
| `sp_entity_id` | Service provider entity ID |
| `idp_entity_id` | Identity provider entity ID |
| `acs_url` | Registered assertion consumer service URL |

~~~ json
[
  {
    "type":
      "https://mcguinness.github.io/tenant-pairing/pair/migrate",
    "tenant": "A17",
    "aud_tenant": "P42",
    "connection": {
      "type": "saml2",
      "sp_entity_id": "https://payroll.example/sp/P42",
      "idp_entity_id": "https://login.example/saml/A17",
      "acs_url": "https://payroll.example/acs/P42"
    }
  }
]
~~~

~~~ json
{
  "issuer": "https://login.example"
}
~~~

## Prove the Original Authority

Each party MUST resolve its own tenant, both entity IDs and the
registered assertion consumer service URL to one active SAML record, and
match the peer tenant where that record holds one. Each party MUST also
confirm that no other tenant of its own holds an active record with the
same entity IDs and `acs_url`, whatever its own record holds. A peer
tenant recorded in a SAML record does not lift this check. Only evidence
outside the SAML records, such as a customer onboarding record under
{{PAIRING}}, can stand in for it. Verify that the original operators
still control the application and publisher. Migration requires a
connection whose accounts resolve by a stable NameID. Moving trust
without account continuity is out of scope. Each party MUST refuse a
connection that, on its side, uses transient NameIDs or resolves
accounts by an attribute, which the SAML NameID format does not carry
(Section 3.2.2 of {{I-D.ietf-oauth-identity-assertion-authz-grant}}).
The publisher MUST require the application origin, all client redirect
URIs and any client key URL to share the origin of `acs_url`. The same
check applies to the required registered `initiate_login_uri` for
Section 9 of {{SAML-MIGRATION}}.

The application MUST bind the setup AS issuer to `idp_entity_id` before
PAR. Accept the exact AS issuer, and use the tenant, recorded for that
connection at establishment ({{saml}}). Otherwise require the entity's
SAML metadata to carry one `mig:OpenIDProvider` element (Section 3.2 of
{{SAML-MIGRATION}}) whose `issuer` is exactly the setup AS issuer. That
document treats the element as a hint. Here it binds only in metadata
admitted under this profile. Use that metadata only if it came from the exact
HTTPS URL trusted at establishment, or is signed by a metadata or
federation key trusted for that entity at establishment, or is signed
with an identity provider signing certificate stored in that SAML
record. The last option requires the identity provider to sign its
metadata with that key. Signed metadata can come from any location, such
as `saml_metadata_uri` in {{SAML-SP-MIGRATION}}. Apply the original
signature policy and reject metadata whose `validUntil` has passed. A
signature that admits the metadata MUST cover the `md:EntityDescriptor`
that carries the element, and such metadata MUST carry a `validUntil`,
which the application checks again before installing. Select exactly the
named entity and identity provider role. For example:

~~~ xml
<md:EntityDescriptor
    xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
    entityID="https://login.example/saml/A17">
  <md:Extensions>
    <mig:OpenIDProvider
        xmlns:mig="urn:ietf:params:xml:ns:saml-connection-migration"
        issuer="https://login.example"/>
  </md:Extensions>
  <!-- md:IDPSSODescriptor with keys and endpoints -->
</md:EntityDescriptor>
~~~

The issuer MUST identify the operator that manages this specific
connection. A fresh pairing by itself cannot replace the original
issuer binding. An administrator's substitution, a new issuer's own
metadata or a pairing established with a different operator cannot
supply that evidence. Reject any conflict with the original records.

## Stage and Test

1. On successful code redemption the IdP binds the authenticated
   client to both entity IDs, the approved tenant and the verified
   callbacks. It permits test authentication for this Migrated Client.
   Preserve SAML. Repeating an identical approval reuses this binding.
2. After verifying the result under {{oidc}} and confirming it under
   {{PAIRING}}, the SP MUST store the replacement as pending. Do not
   change login routing, enable IdP-initiated login, grant a session
   or write an account link.
3. An authorized administrator can start a test from the SP. Run the
   same ID Token validation and account lookup as for production, in
   read-only mode. Report which existing account would be selected
   only to an authorized administrator. Never provision a user, change
   a mapping, issue an application session or grant access in a test.
   Reject ambiguous, missing or conflicting test matches.
4. Only after a successful test and a separate explicit administrator
   action MAY the SP change routing under Section 10 of {{SAML-MIGRATION}}.
   Recheck the active pairing, exact tested configuration and SAML
   authority at cutover. A change requires a new approval and test.
   Keep the SAML route available for local rollback. Apply Sections 9
   and 10.1 of that document for IdP-initiated and staged routing.

## Account Continuity

Apply Section 8 of {{SAML-MIGRATION}}. For this stable NameID profile
the IdP MUST include a `saml-nameid` subject in `sub_id` (Section 4.1
of {{RFC9493}}) in **every** ID Token for a Migrated Client, including
tests. Derive it for this SP and user as specified in Sections 3.2.1
and 3.2.2 of {{I-D.ietf-oauth-identity-assertion-authz-grant}}. If
the original SAML service is later removed, retain the approved
mapping for as long as the migrated binding exists.

Validate the format, exact SAML issuer, SP qualifier when present and
all components the original mapping uses. Reject a missing, transient
or invalid identifier. Resolve a previously linked `iss` and `sub` in
this tenant first, then the unique qualified NameID on this connection.
Refuse ambiguous matches and attempts to bind an account already linked
to a different subject at this issuer. After cutover only, check and
write the link atomically on actual sign-in. Preserve the SAML NameID for
account lookup on rollback. Use independent policy for unknown users.
Never let a reassigned email address transfer an account.

# Initial Sign-In

Neither initial operation grants authority over existing accounts.
A new sign-in relationship MUST NOT by itself authorize linking an
identity to an account that already exists at the application. Link such
an account only on independently verified account ownership, an
explicit assignment by an application administrator authorized to
manage identity bindings for that account, an existing trusted
identity mapping or {{anchor}}. Section 5.7 of {{OIDC-CORE}} forbids
using claims such as `email` as unique identifiers, since they carry no guarantee of
stability or uniqueness. Treat email addresses in SAML assertions the
same way.

Establishing a sign-in relationship does not by itself authorize
creating application accounts or assigning application privileges.
Both require independent application policy.

## First Sign-In with SAML {#saml}

These examples show decoded authorization details followed by the
corresponding resource response. The setup client is distinct
from the SAML service provider entity.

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

## OpenID Connect {#oidc}

The `oidc` operation enables initial sign-in for the authenticated
client and approved tenant. It carries no `connection` and never
initiates account migration. The following checks apply to both
`oidc` and `migrate`.

The client MUST have distinct registered callbacks for setup and
sign-in. Use the authorization code flow with PKCE and client
authentication for sign-in. The returned `issuer` MUST equal the
verified setup AS issuer. Validate discovery and ID Tokens under
{{OIDC-DISCOVERY}} and {{OIDC-CORE}}. Every sign-in ID Token MUST
contain the stable `tenant` claim of Section 2.2 of {{OIDC-ENTERPRISE}}
equal to the `tenant` member. Reject missing, generic or mismatched
values. Issuer, client ID and tenant MUST identify one connection.

# Disablement and Security Considerations

Disabling a pairing blocks further setup, testing and pending cutover
locally. Discard pending changes. The IdP stops pending test access
on local disablement. Already deployed sign-in routes, sessions and
credentials remain subject to their own lifecycle. Removing a sign-in
route does not remove the pairing. An SP can roll back locally while the SAML route remains available.

Apply the destination, key refresh and XML protections of {{PAIRING}}.
Never verify OAuth tokens with a SAML certificate. For an IdP assertion
key, verify a signature over the root `md:EntityDescriptor` and reject
other signed elements to prevent wrapping. Signed metadata alone can be
replayed until expiry and names no client or approval. Require a short
validity period and the authenticated client and administrator checks
above. Refuse overlap with active or suspended configurations.

# Privacy Considerations

Testing can expose account membership and correlate identifiers across
protocols. Limit results to the tested tenant and authorized operator.
Avoid retaining test tokens or exposing them in logs.

# IANA Considerations

This document requests no IANA actions.

--- back

# Open Questions

* Coordinate use of `mig:OpenIDProvider` under authenticated metadata
  with the authors of {{SAML-MIGRATION}}. The discovery hint alone
  does not establish continuity.
* How do deployments obtain per-SP metadata before the pushed request
  when there is no trusted metadata location?

# Acknowledgments
{:numbered="false"}

This profile builds on Aaron Parecki's SAML connection migration work.
