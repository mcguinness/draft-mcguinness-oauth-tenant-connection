<!-- regenerate: off (set to off if you edit this file) -->

# Tenant Connection Authorization Using OAuth 2.0

Acme wants employees with accounts in `AcmeStaff` at its identity
provider, Login, to sign in to `AcmeProd` at Payroll. An administrator
at each provider approves single sign-on between these two tenants.
The approval does not extend to Acme's sandbox at Payroll.

Provisioning requires a separate connection. Login uses a setup token
to read Payroll's SCIM configuration. After setup it uses the client
credentials grant or a signed assertion and [names both tenants](https://mcguinness.github.io/draft-mcguinness-oauth-tenant-connection/draft-mcguinness-oauth-tenant-connection.html#access)
to obtain an access token for Payroll's SCIM service.

An administrator can also approve
[API access](https://mcguinness.github.io/draft-mcguinness-oauth-tenant-connection/draft-mcguinness-oauth-tenant-connection.html#api-access),
which lets an application call the publisher's APIs for one tenant
without a user.

This experimental draft has not been submitted.

| Draft | Editor's copy | What to implement |
| --- | --- | --- |
| Tenant Connection Authorization | [HTML](https://mcguinness.github.io/draft-mcguinness-oauth-tenant-connection/draft-mcguinness-oauth-tenant-connection.html), [text](https://mcguinness.github.io/draft-mcguinness-oauth-tenant-connection/draft-mcguinness-oauth-tenant-connection.txt), [source](draft-mcguinness-oauth-tenant-connection.md) | The OAuth exchange and [single sign-on](https://mcguinness.github.io/draft-mcguinness-oauth-tenant-connection/draft-mcguinness-oauth-tenant-connection.html#sso) using SAML 2.0 or OpenID Connect (OIDC), [user provisioning](https://mcguinness.github.io/draft-mcguinness-oauth-tenant-connection/draft-mcguinness-oauth-tenant-connection.html#scim) using SCIM, [API access](https://mcguinness.github.io/draft-mcguinness-oauth-tenant-connection/draft-mcguinness-oauth-tenant-connection.html#api-access) without a user, and [registration of a workload identity provider](https://mcguinness.github.io/draft-mcguinness-oauth-tenant-connection/draft-mcguinness-oauth-tenant-connection.html#workload) |

The [wiki](https://github.com/mcguinness/draft-mcguinness-oauth-tenant-connection/wiki)
has an [FAQ](https://github.com/mcguinness/draft-mcguinness-oauth-tenant-connection/wiki/FAQ)
on how setup works and which services are defined, and the
[interoperability cases](https://github.com/mcguinness/draft-mcguinness-oauth-tenant-connection/wiki/Interoperability-Cases).

## Checks

Run `python3 -m unittest discover -s tests -p 'check_*.py' -v` with
Python 3.9 or newer. The offline tests check the draft's examples and
the authorization server metadata and client registration in
[examples](examples), and model the authorization decisions. They use
no live credentials or network calls. Independent implementations
still need to exercise the wire flows.

## Contributing

See the [contribution guidelines](CONTRIBUTING.md).

## Command Line Usage

Follow the [build instructions](https://github.com/martinthomson/i-d-template/blob/main/doc/SETUP.md),
then run `make` to generate the text and HTML drafts.
