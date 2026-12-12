<!-- regenerate: off (set to off if you edit this file) -->

# Tenant Pairing for Identity Services

This is the working area for the individual Internet-Draft, "Tenant Pairing for Identity Services".

Tenant Pairing lets an identity provider and an application use an
existing single sign-on connection to verify each other and approve
additional identity services (OpenID Connect, SAML, ID-JAG, WAG)
for a specific pair of tenants. Each request covers one complete service.
Disabling a connection pauses local use and preserves approvals.
Withdrawing sign-in removes the connection it established and ends
approvals that depend on it. Active workload issuer trust survives
removal of the sign-in connection used to verify its request.
Parties without an existing connection can establish sign-in first
and use the resulting connection to request other services.

Status: unsubmitted. Workgroup and category are placeholders; see the
Open Issues appendix.

* [Editor's Copy](https://mcguinness.github.io/draft-mcguinness-tenant-pairing/#go.draft-mcguinness-tenant-pairing.html)
* [Datatracker Page](https://datatracker.ietf.org/doc/draft-mcguinness-tenant-pairing)
* [Individual Draft](https://datatracker.ietf.org/doc/html/draft-mcguinness-tenant-pairing)
* [Compare Editor's Copy to Individual Draft](https://mcguinness.github.io/draft-mcguinness-tenant-pairing/#go.draft-mcguinness-tenant-pairing.diff)


## Contributing

See the
[guidelines for contributions](https://github.com/mcguinness/draft-mcguinness-tenant-pairing/blob/main/CONTRIBUTING.md).

The contributing file also has tips on how to make contributions, if you
don't already know how to do that.

## Command Line Usage

Formatted text and HTML versions of the draft can be built using `make`.

```sh
$ make
```

Command line usage requires that you have the necessary software installed.  See
[the instructions](https://github.com/martinthomson/i-d-template/blob/main/doc/SETUP.md).

