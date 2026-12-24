<!-- regenerate: off (set to off if you edit this file) -->

# Tenant Connection Authorization Using OAuth 2.0

Acme wants employees from tenant `A17` at its identity provider to
sign in to Payroll tenant `P42`. Both providers check that the tenants
belong to Acme. Each approves one service. Approval of single sign-on gives
Acme's build platform no access to Payroll.

This experimental draft has not been submitted.

| Draft | Editor's copy | What to implement |
| --- | --- | --- |
| Tenant Connection Authorization | [HTML](https://mcguinness.github.io/draft-mcguinness-oauth-tenant-connection/draft-mcguinness-oauth-tenant-connection.html), [text](https://mcguinness.github.io/draft-mcguinness-oauth-tenant-connection/draft-mcguinness-oauth-tenant-connection.txt), [source](draft-mcguinness-oauth-tenant-connection.md) | The OAuth exchange and [single sign-on](https://mcguinness.github.io/draft-mcguinness-oauth-tenant-connection/draft-mcguinness-oauth-tenant-connection.html#sso) using SAML 2.0 or OpenID Connect (OIDC), [user provisioning](https://mcguinness.github.io/draft-mcguinness-oauth-tenant-connection/draft-mcguinness-oauth-tenant-connection.html#scim) using SCIM, and [registration of a workload identity provider](https://mcguinness.github.io/draft-mcguinness-oauth-tenant-connection/draft-mcguinness-oauth-tenant-connection.html#workload) |

## Implementing the draft

Start with the [minimal OIDC setup](examples/README.md#start-with-openid-connect).
The [FAQ](docs/faq.md) explains the roles, approval and recovery rules.
Use the [interoperability cases](docs/interoperability.md) from the same
revision as the draft. These versioned guides supersede the wiki copies.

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
