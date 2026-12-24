# Tenant Connection FAQ

This guide and the [interoperability cases](interoperability.md) follow
the [draft in this branch](../draft-mcguinness-oauth-tenant-connection.md).
The draft defines the protocol.

## What does an administrator approve?

One service for one pair of tenants. Acme's production and development
tenants can both belong to Acme. The administrator chooses which one
to connect. Approval of sign-in does not also approve provisioning.

## What is the smallest useful implementation?

Start with the [OIDC example](../examples/README.md#start-with-openid-connect).
It uses a registered client, trusted ownership records and one person
authorized at both providers. It needs no publisher-initiated setup,
deferred response, application authorization server or connection assertions.

## Who is the application?

The provider running the OAuth client that requests configuration.
For SSO, Payroll is the application. For SCIM, the identity provider
is the application. For workload registration, Payroll requests
configuration from the build platform. Either party can start the
browser journey. Starting it never selects the OAuth roles.

## Can the same evidence support more than one service?

Yes, if independently verified ownership evidence covers the relevant
identifiers, service and purpose and remains valid. Recheck assignments
when roles reverse. A contact check for SSO cannot establish ownership
for provisioning, even if someone records the answer in a directory.
Workload registration requires ownership evidence. Every service needs
its own approvals.

## Must one person administer both providers?

No. The requester must be allowed to request the service at both.
A different administrator can approve at either provider. An earlier
approval must identify who can use it and remain valid for the exact
terms. A person acting as requester, approver or confirmer cannot also
serve as the independent customer contact for that setup.

## What happens when a decision takes time?

The application obtains local approval before PAR. The publisher can
defer the token response if the client requested that option. The
publisher commits on a successful redemption or poll. The application
commits separately at installation.

| Service | Before installation |
| --- | --- |
| OIDC | Verify all five values. Confirmation is required once the original setup token expires. |
| SAML | Verify metadata and ACS selection, then confirm. |
| SCIM | Verify the SCIM base URI and operator, then confirm. |
| Workload | Verify the workload issuer, confirm and repeat the GET. |

All services require rechecks at installation. Queuing work never
extends a token or an approval. If the token expires after a successful
response, use a connection assertion when supported and confirm the
result. Repeat the GET after confirmation if the token expired.
Otherwise restart authorization if renewal is unavailable. A lost
token response always requires a new authorization.

## How is later access authorized?

A connection assertion identifies the caller, both tenants, approved
terms and resource. The recipient checks its active record and issues
a short-lived DPoP-bound token. No refresh token is issued. Generic
client authentication alone does not identify the approved connection.

Only the SCIM profile requires the publisher to accept these assertions.
Other services can use them to read configuration if supported. A
publisher calling back also needs an approved application authorization
server that accepts the assertion for this connection. Reading back an
installed configuration requires an advertised endpoint.

## What changes require another setup?

Verified key rotation can preserve a connection. Certain metadata
changes are allowed for the same issuer. Registered OIDC redirect URIs
remain governed by the client registration. New service terms require
new approval. An existing SSO configuration blocks different terms
until removed, even if installation failed at the application.

## What happens when one provider disables a connection?

The decision is local. A peer might still have a record. Disablement
blocks new setup until an authorized administrator explicitly lifts
the prohibition. Removing the record does not lift it. Removing an
active record without disabling it creates no prohibition. Coordinate
removal with the peer when both sides need to stop.

Stopping SCIM leaves existing accounts and sessions in place. Removing
SSO at the application requires fresh account linking on a later setup.
Disabling a workload registration does not revoke every previously
issued credential.

## Why does this specification cover four services?

SAML, OIDC, SCIM and workload registration use the same setup flow.
Each has separate authorization, configuration and runtime rules.
Implement only the roles and services needed. The examples and
[offline tests](../tests/) cover all four.
