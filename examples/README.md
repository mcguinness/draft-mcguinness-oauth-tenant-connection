# Reading the examples

Run this from the repository root with Python 3.9 or newer.

```sh
python3 -B -m unittest discover -s tests -p 'check_*.py'
```

The [draft](../draft-mcguinness-oauth-tenant-connection.md) gives the full
SAML HTTP exchange. These files show decoded fields, decisions and
variations on that exchange. Each service example stands alone. Treat
the example issuers, client permissions, verified keys and customer
records as provisioned separately. Signatures, keys, proofs and tokens
are omitted or represented by placeholders. The tests exercise the
examples and decisions offline. Use fresh credentials for [live
interoperability checks](../docs/interoperability.md).

## Start with OpenID Connect

In [oidc.json](oidc.json) the administrator at both providers selects
Payroll P42 and the identity provider's A17. Each provider independently
verifies Acme's ownership and approves this pair.

1. Check the publisher metadata and client registration. This issuer
   supports code redemption without deferral or connection assertions.
2. Send `authorization_details` in PAR. The example assumes an
   immediate token response. The registered `scope` applies to sign-in.
   Omit `scope` from setup.
3. Read `configuration` with the setup token. Match all five fields.
   Recheck the approval, records and metadata before installing. This
   example completes within the original token lifetime.
4. For a later sign-in, compare the verified ID Token with
   `id_token_claims`. This is a separate transaction.

## SAML

[Registration](client-registration.json) and [publisher metadata](authorization-server-metadata.json)
support the appendix exchange. [Payroll metadata](saml-sp.xml) and
[identity provider metadata](saml-idp.xml) illustrate endpoint selection,
a persistent NameID format and a required mail attribute. Keys are omitted.
Check the approved ACS against the registered location. An administrator
at the identity provider separately authorizes release of mail.

## Provisioning

[scim.json](scim.json) reverses the OAuth roles. The identity provider
requests access as the client for A17. Payroll publishes configuration
for P42. Independently verify Payroll operates the off-origin SCIM endpoint.
Confirm and install before making any SCIM request.

The decoded `connection_assertion` represents `EXAMPLE_SCIM_ASSERTION`
in the subsequent token request. Its top-level tenant is A17. The
nested approved request still identifies P42 as publisher. Send a DPoP
proof with the request and a new proof for the same key with the Users
GET. The resource in both the assertion and the form is the SCIM base
URI. The earlier setup token is valid only for configuration.

## Workloads

[workload.json](workload.json) distinguishes the setup issuer from the
workload issuer. Verify ownership without first contact. After confirmation,
repeat the configuration GET and verify an unchanged result. The four
`registration_claims` are the signed selection fields of a later grant,
not a complete grant. The application still decides permissions for P42.

## Waiting and recovery

[deferred.json](deferred.json) adds the indicated fields to the appendix
PAR and redemption. Use the same transaction key with fresh proofs and
client assertions on each poll. Times are seconds after the initial
deferred response. Approval at 370 seconds does not commit the publisher.
The poll at 600 seconds does.

[recovery.json](recovery.json) lists the next actions for separate
interruptions with a 300-second setup token. The expiry cases assume a
successful token response and a cached configuration. The queued OIDC
examples use the minimal issuer without assertion support. A lost token
response always requires a new authorization, even when the publisher
already has an active record.
