"""Executable decision examples. OAuth and signature validation are assumed."""

import re
import unittest
from dataclasses import dataclass, replace
from urllib.parse import urlsplit

from check_examples import (CLIENT, API_ACCESS, DRAFT, PROVISIONER, SAML, SCIM, TYPE_PREFIX, WORKLOAD,
                            examples, fixture, oidc_examples, section)

OIDC = section("oidc")


class DraftRequirements(unittest.TestCase):
    """Keep normative clauses in sync with the decisions modeled below."""

    def test_commit_is_the_only_term_for_making_a_configuration_effective(self):
        self.assertNotRegex(DRAFT, r"(?i)\binstall")

    def test_role_table_matches_the_services(self):
        def text(anchor):
            return " ".join(section(anchor).split()).lower()
        rows = [[cell.strip().lower() for cell in line.strip("|").split("|")]
                for line in section("service-comparison").splitlines()
                if line.startswith("| ")]
        roles = {service: pair for service, *pair in rows[2:7]}
        self.assertEqual(rows[0], ["service", "application", "publisher"])
        for name, anchor, sentence in (
                ("openid connect", "oidc", "client acts as the openid connect {} and the "
                 "publisher as the {}."),
                ("saml 2.0", "saml", "application acts as the saml {} and the publisher as "
                 "the saml {}."),
                ("user provisioning", "scim", "the application acts as the {} and the "
                 "publisher as the {}.")):
            with self.subTest(service=name):
                self.assertIn(sentence.format(*roles[name]), text(anchor))
        self.assertEqual(roles["workload"],
                         ["operates the authorization server that accepts workload grants",
                          "operates the workload identity provider"])
        self.assertIn("the application registers the publisher's workload identity provider "
                      "at its own authorization server", text("workload"))

    def test_failed_metadata_validation_requires_discard(self):
        text = " ".join(section("saml-refresh").split())
        self.assertIn("A provider MUST NOT use retrieved metadata that fails validation.", text)
        self.assertIn("MUST NOT register a new ACS location through a refresh", text)
        self.assertIn("application MUST ignore that location", text)

    def test_sso_publisher_checks_active_configuration(self):
        text = " ".join(section("sso-disable").split())
        self.assertIn("The publisher MUST check that its configuration is active "
                      "before issuing a SAML assertion, a sign-in authorization code, "
                      "or an ID Token", text)
        self.assertIn("MUST apply the requirements in {{sso-disable}}",
                      " ".join(section("profiles").split()))

    def test_client_id_metadata_document_rules(self):
        text = " ".join(section("client").split())
        self.assertIn("The RECOMMENDED client identifier is the URL of a Client ID "
                      "Metadata Document", text)
        self.assertIn("Authorization servers SHOULD support these documents.", text)
        self.assertIn("The application origin is the origin of the client identifier. The "
                      "authorization server MUST verify this origin and its operator "
                      "before retrieving the document, except as described in "
                      "{{api-access-permission}}.", text)
        self.assertIn("MUST reject the document if the redirect URIs or `jwks_uri` have "
                      "another origin", text)
        self.assertIn("apply whenever the authorization server uses a Client ID Metadata "
                      "Document, including for a client that it registered in advance", text)
        self.assertIn("The document MUST list `private_key_jwt` in "
                      "`token_endpoint_auth_methods_supported`. The authorization server "
                      "MUST reject a document that does not meet this requirement.", text)
        self.assertIn("Permission for all tenants is given once for a client identifier",
                      text)
        self.assertIn("nor a Client ID Metadata Document alone grants permission", text)
        self.assertIn("If the publisher has not registered the client in advance, the "
                      "client MUST NOT send a pushed authorization request unless the "
                      "metadata also contains `client_id_metadata_document_supported` with "
                      "the value `true`", " ".join(section("discovery").split()))

    def test_access_requests_authenticate_the_client(self):
        self.assertIn("During setup and when using the client credentials grant "
                      "({{access-request}}), the client MUST authenticate at the PAR and token endpoints using "
                      "`private_key_jwt`", " ".join(section("client-auth").split()))
        self.assertIn("The client authenticates and sends a DPoP proof as described in "
                      "{{client-auth}}. It can use any DPoP key.",
                      " ".join(section("access-request").split()))

    def test_client_registers_the_grant_for_access(self):
        self.assertIn("`grant_types` in the registration MUST include "
                      "`authorization_code` and at least one of `client_credentials` and, for "
                      "connection assertions, `urn:ietf:params:oauth:grant-type:jwt-bearer`.",
                      " ".join(section("client-document").split()))
        self.assertIn("`grant_types_supported` MUST also include `client_credentials`. "
                      "The client MUST check for this value before PAR and abort setup if "
                      "it is missing.", " ".join(section("capabilities").split()))
        self.assertIn("MUST reject a pushed request for such a service if the "
                      "registration omits `authorization_code` or allows neither way of "
                      "obtaining access that the server supports", " ".join(section("client-document").split()))
        self.assertIn("The publisher MUST NOT grant access based on a connection unless "
                      "both tenants are named in `authorization_details` or in a "
                      "connection assertion.",
                      " ".join(section("access-scope").split()))
        for service in ("scim-access", "api-access-token"):
            self.assertIn("The application obtains access tokens as described in {{access}}.",
                          " ".join(section(service).split()))

    def test_unusable_client_metadata_has_the_same_errors_everywhere(self):
        self.assertIn("client authentication and proof errors in {{par-error}}",
                      " ".join(section("token-error").split()))
        self.assertIn("client authentication and proof errors in {{par-error}}",
                      " ".join(section("access-error").split()))
        error, = re.findall(r"^`invalid_client`\n: (.*?)\n\n", section("par-error"),
                            re.M | re.S)
        self.assertIn("Client ID Metadata Document is not acceptable",
                      " ".join(error.split()))
        self.assertIn("503", error)

    def test_disabled_workload_registration_stops_issuance(self):
        text = " ".join(section("workload-disable").split())
        self.assertIn("The publisher MUST stop issuing grants for a registration "
                      "when it disables or removes that registration", text)

    def test_only_the_setup_token_reads_the_configuration(self):
        self.assertIn("The resulting access token gives no access to the tenant "
                      "configuration endpoint ({{read}}).",
                      " ".join(section("access-scope").split()))
        self.assertIn("| Token expired before the configuration request succeeded | "
                      "Restart. |", section("recovery"))

    def test_token_response_repeats_the_request(self):
        text = " ".join(section("access-response").split())
        self.assertIn("With client credentials, the `authorization_details` parameter contains the array "
                      "from this token request, unchanged. With a connection assertion, the "
                      "response omits this parameter.", text)
        self.assertIn("valid only at the requested `resource`, for this application, "
                      "connection and granted scopes", text)
        self.assertIn("If the service defines scopes, the response MUST include `scope` "
                      "with the granted scopes.", text)
        self.assertIn("MUST bind the access token to the key of the DPoP proof in the "
                      "token request", text)

    def test_unmatched_connection_is_not_explained(self):
        text = " ".join(section("access-error").split())
        self.assertIn("For `invalid_authorization_details` and `invalid_grant`, the "
                      "server MUST NOT disclose which of the conditions applies.", text)
        # Resource, grant type and scope errors come only after a connection matched.
        text = " ".join(section("access-processing").split())
        self.assertIn("MUST first authenticate the client and validate the DPoP proof "
                      "({{access-request}}), or validate the connection assertion", text)
        self.assertEqual(re.findall(r"\d\. \*\*(\w+)\.\*\*", text),
                         ["Connection", "Permission", "Resource", "Grant", "Scope"])

    def test_token_decides_the_service_at_a_shared_url(self):
        text = " ".join(section("profile-resources").split())
        self.assertIn("MUST determine from the access token, not from the URL, which "
                      "connection and service a request uses. It MUST NOT accept a token "
                      "issued for one connection as authorization under another.", text)
        self.assertIn("A resource MUST NOT be the tenant configuration endpoint.", text)

    def test_access_request_can_be_repeated_after_a_failure(self):
        self.assertIn("the application can repeat the request with a new DPoP proof and "
                      "a new client assertion or connection assertion. After a nonce "
                      "challenge, it can reuse an unexpired connection assertion with a new "
                      "proof for the same key. The restrictions on retries in {{recovery}} "
                      "apply only to setup requests.",
                      " ".join(section("access-error").split()))

    def test_workload_grants_use_only_the_registered_key_source(self):
        text = " ".join(section("workload-validation").split())
        self.assertIn("MUST verify the signature using only keys obtained from the "
                      "`jwks_uri` currently registered for the workload issuer", text)

    def test_id_token_requires_both_tenant_claims(self):
        text = section("oidc-processing")
        self.assertIn("OpenID Provider MUST include both of the following claims "
                      "in the ID Token", " ".join(text.split()))
        self.assertEqual(re.findall(r"^`(\w+)`\n: ", text, re.M), ["tenant", "aud_tenant"])

    def test_missing_configuration_proof_and_bearer_challenge(self):
        text = " ".join(section("config-error").split())
        self.assertIn("| 401 error | Condition |", text)
        self.assertIn("| `invalid_dpop_proof` | DPoP authentication with a missing "
                      "or invalid proof |", text)
        self.assertIn("Bearer authentication scheme, the challenge MUST NOT contain "
                      "an error code", text)

    def test_scim_redirects_stay_under_the_approved_base(self):
        text = " ".join(section("ssrf").split())
        self.assertIn("MUST NOT follow redirects on back-channel requests except "
                      "for SCIM protocol requests", text)
        self.assertIn("MUST NOT follow a redirect unless the target is a SCIM "
                      "endpoint under the approved `scim_base_uri`", text)
        self.assertIn("MUST repeat the destination checks above and send a fresh "
                      "DPoP proof for the new target URI", text)


@dataclass(frozen=True)
class Tenants:
    application: str
    aud_tenant: str
    issuer: str
    tenant: str


# Services for which each provider needs ownership evidence, whatever its policy.
OWNERSHIP_REQUIRED = {"workload"}


def same_tenant(first, second, operator_info):
    """Whether two qualified identifiers name one tenant.

    Each source maps qualified identifiers to the operator's own tenant record.
    """
    if first == second:
        return True
    known = [(s[first], s[second]) for s in operator_info if first in s and second in s]
    return bool(known) and all(a == b for a, b in known)


@dataclass(frozen=True)
class Evidence:
    tenants: Tenants
    source: str
    scope: frozenset  # allowed uses
    current: bool = True
    verified_by: str = ""  # how ownership was established
    authoritative: bool = False  # a directory's authority for tenant ownership
    independent_of_peer: bool = False  # a directory the peer does not control
    operator_info: tuple = ()  # trusted sources that map qualified identifiers
    workload_assignment: bool = False  # optional evidence under local policy

    @classmethod
    def from_records(cls, tenants, records, scope):
        # Keys include the provider and its exact tenant identifier.
        app = records.get((tenants.application, tenants.aud_tenant))
        peer = records.get((tenants.issuer, tenants.tenant))
        if not app or app != peer:
            raise PermissionError
        return cls(tenants, "onboarding", scope, verified_by="independent")

    def names(self, tenants):
        """Whether the evidence is about these tenants, in the same or reversed roles."""
        mine, wanted = ([(t.application, t.aud_tenant), (t.issuer, t.tenant)]
                        for t in (self.tenants, tenants))
        return any(all(same_tenant(a, b, self.operator_info) for a, b in zip(mine, pair))
                   for pair in (wanted, wanted[::-1]))

    def covers(self, tenants, service, purpose):
        if not self.current or not self.names(tenants):
            return False
        if (self.source not in ("onboarding", "directory", "federation")
                or self.verified_by != "independent"
                or (self.source == "directory"
                    and not (self.independent_of_peer and self.authoritative))):
            return False
        return (service, purpose) in self.scope


class Provider:
    """Local decisions for fixed service terms, assuming client permission at PAR."""

    def __init__(self, evidence=None, *, policy=(), require_assignment=False):
        self.evidence = evidence
        self.policy = set(policy)  # further services that need ownership evidence
        self.require_assignment = require_assignment
        self.records = {}
        self.pending = {}
        self.disabled = set()
        self.different_owners = set()  # pairs of tenants, for every service
        self.withdrawn = set()  # client permission for the tenants and one service

    @staticmethod
    def affected(key):
        tenants, service = key
        if service in ("saml", "oidc"):
            return {(tenants, "saml"), (tenants, "oidc")}
        return {key}

    @staticmethod
    def authorized(tenants, service, permissions):
        # Workload trust needs authority for this exact pair of tenants.
        if service == "workload":
            return (service, tenants) in permissions
        return service in permissions

    def ended(self, tenants, service):
        return tenants in self.different_owners or (tenants, service) in self.withdrawn

    def eligible(self, tenants, service, purpose):
        # A known contradiction counts even if no ownership evidence is required.
        if self.ended(tenants, service):
            return False
        if service not in OWNERSHIP_REQUIRED | self.policy:
            return True
        # There is no fallback to the administrators' approvals.
        if self.evidence is None or not self.evidence.covers(tenants, service, purpose):
            return False
        # Local policy can also require evidence of the workload assignment.
        return not (service == "workload" and self.require_assignment
                    and not self.evidence.workload_assignment)

    def approve(self, tenants, service, purpose, client, permissions, *, lift=False):
        key = (tenants, service)
        if (not self.authorized(tenants, service, permissions)
                or (key in self.disabled and not lift)
                or not self.eligible(tenants, service, purpose)):
            raise PermissionError
        if (self.affected(key) - {key}).intersection(self.records):
            raise PermissionError
        handle = object()
        # Keep the approving administrator's permissions to recheck at commit.
        self.pending[handle] = key, purpose, client, lift, permissions
        return handle

    def may_proceed(self, handle):
        """Repeat the checks before a step, such as a poll, without a change."""
        if handle not in self.pending:
            return False
        return self.permitted(*self.pending[handle])

    def permitted(self, key, purpose, client, lift, permissions):
        # Approval and authority, evidence, client, conflicts and prohibitions.
        return (self.authorized(*key, permissions)
                and (key not in self.disabled or lift)
                and self.eligible(*key, purpose)
                and self.records.get(key, client) == client
                and not (self.affected(key) - {key}).intersection(self.records))

    def commit(self, handle):
        if handle not in self.pending:
            raise PermissionError
        setup = self.pending.pop(handle)
        key, _, client, lift, *_ = setup
        if not self.permitted(*setup):
            # The proposed changes are not applied, but the connection can end.
            if self.ended(*key) and key in self.records:
                self.disable(key)
            raise PermissionError
        if lift:
            self.disabled.difference_update(self.affected(key))
        self.records[key] = client

    def cancel(self, key):
        affected = self.affected(key)
        self.pending = {h: v for h, v in self.pending.items() if v[0] not in affected}

    def disable(self, key):
        self.disabled.update(self.affected(key))
        self.cancel(key)

    def remove(self, key):
        self.records.pop(key, None)
        self.cancel(key)


class EvidenceReuse(unittest.TestCase):
    def setUp(self):
        _, result = examples(SAML)
        self.tenants = Tenants(**{k: result[k] for k in Tenants.__annotations__})
        self.sign_in = ("saml", "single sign-on")
        self.trust = ("workload", "workload trust")
        self.provisioning = ("scim", "user provisioning")
        self.scope = frozenset([self.sign_in, self.trust])
        self.evidence = Evidence(self.tenants, "onboarding", self.scope,
                                 verified_by="independent")
        self.build = {("workload", self.tenants)}  # authority for this pair

    def test_combine_records_and_authorize_workload_separately(self):
        app = (self.tenants.application, self.tenants.aud_tenant)
        peer = (self.tenants.issuer, self.tenants.tenant)
        for records in ({app: "Acme"}, {app: "Acme", peer: "Other"},
                        {app: "Acme", (peer[0], "Contractors"): "Acme"}):
            with self.assertRaises(PermissionError):
                Evidence.from_records(self.tenants, records, self.scope)
        ownership = Evidence.from_records(self.tenants, {app: "Acme", peer: "Acme"},
                                          self.scope)
        self.assertTrue(ownership.covers(self.tenants, *self.sign_in))
        self.assertTrue(ownership.covers(self.tenants, *self.trust))
        # Common ownership alone grants no authority for workload trust.
        side = Provider(ownership)
        other = {("workload", replace(self.tenants, aud_tenant="AcmeSandbox"))}
        for permissions in ({"saml"}, {"workload"}, other):
            with self.subTest(permissions=permissions), self.assertRaises(PermissionError):
                side.approve(self.tenants, *self.trust, "build", permissions)
        side.commit(side.approve(self.tenants, *self.trust, "build", self.build))

    def test_local_policy_can_require_assignment_evidence(self):
        strict = Provider(self.evidence, require_assignment=True)
        with self.assertRaises(PermissionError):
            strict.approve(self.tenants, *self.trust, "build", self.build)
        pending = Provider(self.evidence).approve(self.tenants, *self.trust, "build",
                                                  self.build)
        self.assertIsNotNone(pending)
        strict.evidence = replace(self.evidence, workload_assignment=True)
        strict.commit(strict.approve(self.tenants, *self.trust, "build", self.build))

    def test_commit_rechecks_administrator_authority(self):
        side = Provider(self.evidence)
        permissions = set(self.build)
        pending = side.approve(self.tenants, *self.trust, "build", permissions)
        permissions.clear()  # authority for the pair revoked before commit
        with self.assertRaises(PermissionError):
            side.commit(pending)
        self.assertNotIn((self.tenants, "workload"), side.records)

    def test_failed_retry_can_still_disable_the_connection(self):
        key = (self.tenants, "saml")
        for ended in (False, True):
            with self.subTest(ended=ended):
                side = Provider(self.evidence, policy=["saml"])
                side.commit(side.approve(self.tenants, *self.sign_in, "client", {"saml"}))
                retry = side.approve(self.tenants, *self.sign_in, "client", {"saml"})
                other = side.approve(self.tenants, *self.sign_in, "client", {"saml"})
                if ended:
                    side.withdrawn.add(key)
                else:  # The evidence expired, which does not end the connection.
                    side.evidence = replace(self.evidence, scope=frozenset())
                with self.assertRaises(PermissionError):
                    side.commit(retry)
                # Only the end of the connection disables it and cancels other setups.
                self.assertEqual(side.records, {key: "client"})
                self.assertEqual(key in side.disabled, ended)
                self.assertEqual(other in side.pending, not ended)

    def reversed_roles(self):
        """The tenants of the provisioning example and the mapping of Payroll's names."""
        _, result = examples(SCIM)
        tenants = Tenants(**{k: result[k] for k in Tenants.__annotations__})
        payroll = {(self.tenants.application, self.tenants.aud_tenant): "customer 7",
                   (tenants.issuer, tenants.tenant): "customer 7"}
        return tenants, payroll

    def test_ownership_column_matches_the_services(self):
        rows = [[cell.strip() for cell in line.strip("|").split("|")]
                for line in section("service-comparison").splitlines()
                if line.startswith("|")]
        start, = [i for i, row in enumerate(rows) if "Ownership evidence" in row]
        column = rows[start].index("Ownership evidence")
        self.assertEqual({row[0].split(" (")[0]: row[column] for row in rows[start + 2:]},
                         {"OpenID Connect": "Optional", "SAML 2.0": "Optional",
                          "User provisioning": "Optional", "API access": "Optional",
                      "Workload": "Required"})

    def test_approval_at_both_providers_completes_sso_and_provisioning(self):
        # One administrator, no ownership evidence at either provider.
        for service, purpose in (self.sign_in, ("oidc", "single sign-on"),
                                 self.provisioning):
            with self.subTest(service=service):
                app, publisher = Provider(), Provider()
                args = (self.tenants, service, purpose, "client")
                for side in (publisher, app):
                    with self.assertRaises(PermissionError):
                        side.approve(*args, set())  # each provider needs its own approval
                    side.commit(side.approve(*args, {service}))
                self.assertEqual(app.records, publisher.records)

    def test_required_evidence_never_falls_back_to_approval(self):
        outdated = replace(self.evidence, current=False)
        other = replace(self.evidence, tenants=replace(self.tenants, tenant="Contractors"))
        for request, policy, permissions in ((self.trust, (), self.build),
                                             (self.sign_in, ["saml"], {"saml"})):
            args = (self.tenants, *request, "client", permissions)
            for evidence in (None, outdated, other):
                with self.subTest(request=request, evidence=evidence):
                    side = Provider(evidence, policy=policy)
                    with self.assertRaises(PermissionError):
                        side.approve(*args)
                    self.assertFalse(side.records)
            side = Provider(self.evidence, policy=policy)
            side.commit(side.approve(*args))

    def test_known_different_owners_stop_setup_without_required_evidence(self):
        side = Provider()
        args = (self.tenants, *self.sign_in, "login", {"saml"})
        pending = side.approve(*args)
        side.different_owners.add(self.tenants)
        self.assertFalse(side.may_proceed(pending))
        with self.assertRaises(PermissionError):
            side.commit(pending)
        # The conflict concerns the tenants, so it stops every service.
        for service, purpose in (self.sign_in, ("oidc", "single sign-on"),
                                 self.provisioning):
            with self.subTest(service=service), self.assertRaises(PermissionError):
                side.approve(self.tenants, service, purpose, "login", {service})
        self.assertFalse(side.records)

    def test_withdrawn_permission_stops_only_that_service(self):
        side = Provider()
        side.withdrawn.add((self.tenants, "saml"))
        with self.assertRaises(PermissionError):
            side.approve(self.tenants, *self.sign_in, "login", {"saml"})
        side.commit(side.approve(self.tenants, *self.provisioning, "login", {"scim"}))

    def test_role_reversal_needs_the_same_tenant(self):
        tenants, payroll = self.reversed_roles()
        old = (self.tenants.application, self.tenants.aud_tenant)
        new = (tenants.issuer, tenants.tenant)
        self.assertEqual(old[1], new[1])  # equal identifiers alone prove nothing
        owned = replace(self.evidence, scope=frozenset([self.provisioning]))
        for info, expected in (((payroll,), True), ((), False),
                               (({old: "customer 7"},), False),
                               (({old: "customer 7", new: "customer 8"},), False),
                               ((payroll, {old: "customer 7", new: "customer 8"}), False)):
            with self.subTest(info=info):
                mapped = replace(owned, operator_info=info)
                self.assertEqual(mapped.covers(tenants, *self.provisioning), expected)

    def test_provisioning_after_sso_has_its_own_administrator(self):
        tenants, _ = self.reversed_roles()
        side = Provider()
        side.commit(side.approve(self.tenants, *self.sign_in, "login", {"saml"}))
        args = (tenants, *self.provisioning, "provision")
        # An administrator of SSO alone cannot approve provisioning.
        with self.assertRaises(PermissionError):
            side.approve(*args, {"saml"})
        self.assertEqual(list(side.records), [(self.tenants, "saml")])
        side.commit(side.approve(*args, {"scim"}))
        self.assertEqual(len(side.records), 2)
        side.disable((tenants, "scim"))
        side.remove((tenants, "scim"))
        with self.assertRaises(PermissionError):
            side.approve(*args, {"scim"})
        self.assertEqual(list(side.records), [(self.tenants, "saml")])

    def test_restoring_sso_requires_new_setup_and_lift_without_removal(self):
        key, purpose = (self.tenants, "saml"), self.sign_in[1]
        side = Provider(self.evidence, policy=["saml"])
        side.commit(side.approve(*key, purpose, "login", {"saml"}))
        side.disable(key)
        with self.assertRaises(PermissionError):
            side.approve(*key, purpose, "login", {"saml"})
        with self.assertRaises(PermissionError):
            side.commit(side.approve(*key, purpose, "other", {"saml"}, lift=True))
        with self.assertRaises(PermissionError):
            side.approve(*key, purpose, "login", {"scim"}, lift=True)
        side.evidence = replace(self.evidence, current=False)
        with self.assertRaises(PermissionError):
            side.approve(*key, purpose, "login", {"saml"}, lift=True)
        side.evidence = self.evidence
        approval = side.approve(*key, purpose, "login", {"saml"}, lift=True)
        self.assertIn(key, side.disabled)
        side.commit(approval)
        self.assertNotIn(key, side.disabled)
        self.assertEqual(side.records, {key: "login"})

    def test_directory_authority_and_independence(self):
        directory = replace(self.evidence, source="directory", authoritative=True,
                            independent_of_peer=True)
        args = (self.tenants, *self.trust, "build", self.build)
        side = Provider(directory)
        side.commit(side.approve(*args))
        self.assertFalse(directory.covers(self.tenants, "saml", "migration"))
        for change in ({"authoritative": False}, {"independent_of_peer": False},
                       {"current": False}):
            with self.subTest(change=change), self.assertRaises(PermissionError):
                Provider(replace(directory, **change)).approve(*args)

    def test_no_record_launders_an_approval_or_service_record(self):
        for basis in ("", "approval", "service record", "configuration result",
                      "confirmation of the pair"):
            for source in ("directory", "onboarding", "federation"):
                with self.subTest(basis=basis, source=source):
                    evidence = replace(self.evidence, source=source, verified_by=basis,
                                       authoritative=True, independent_of_peer=True)
                    self.assertFalse(evidence.covers(self.tenants, *self.sign_in))
                    with self.assertRaises(PermissionError):
                        Provider(evidence).approve(self.tenants, *self.trust, "build",
                                                   self.build)

    def test_independent_scope_and_source(self):
        onboarding = replace(self.evidence, scope=frozenset([self.sign_in]))
        federation = replace(onboarding, source="federation",
                             verified_by="independent")
        for scoped in (onboarding, federation):
            self.assertTrue(scoped.covers(self.tenants, *self.sign_in))
            self.assertFalse(scoped.covers(self.tenants, *self.trust))
        for basis in ("", "approval", "configuration result",
                      "service record"):
            unverified = replace(federation, verified_by=basis)
            self.assertFalse(unverified.covers(self.tenants, *self.sign_in))
        for source in ("approval", "service record", "configuration result"):
            evidence = replace(self.evidence, source=source)
            self.assertFalse(evidence.covers(self.tenants, *self.sign_in))
            self.assertFalse(evidence.covers(self.tenants, *self.trust))

    def test_both_providers_must_have_evidence(self):
        def setup(application, publisher):
            if not application.covers(self.tenants, *self.trust):
                return "stop before PAR"
            if not publisher.covers(self.tenants, *self.trust):
                return "access_denied"
            return "eligible for approval"

        for change in ({"aud_tenant": "AcmeSandbox"}, {"tenant": "Contractors"},
                       {"issuer": self.tenants.issuer + "/other"},
                       {"application": "https://other.example"}):
            bad = replace(self.evidence, tenants=replace(self.tenants, **change))
            self.assertEqual(setup(bad, self.evidence), "stop before PAR")
            self.assertEqual(setup(self.evidence, bad), "access_denied")
        self.assertEqual(setup(self.evidence, self.evidence), "eligible for approval")

    def test_service_authority_client_binding_and_identical_retry(self):
        side = Provider(self.evidence)
        for _ in range(2):
            side.commit(side.approve(self.tenants, *self.sign_in, "login", {"saml"}))
        self.assertEqual(len(side.records), 1)
        with self.assertRaises(PermissionError):
            side.commit(side.approve(self.tenants, *self.sign_in, "other", {"saml"}))
        with self.assertRaises(PermissionError):
            side.approve(self.tenants, *self.trust, "login", {"saml"})
        side.commit(side.approve(self.tenants, *self.trust, "build", self.build))
        self.assertEqual(len(side.records), 2)

    def test_lost_response_after_publisher_commit(self):
        app, publisher = Provider(), Provider()
        args = (self.tenants, *self.sign_in, "login", {"saml"})
        publisher.commit(publisher.approve(*args))
        self.assertFalse(app.records)
        for side in (publisher, app):
            side.commit(side.approve(*args))
        self.assertEqual(app.records, publisher.records)
        self.assertEqual(len(publisher.records), 1)

    def test_setup_after_only_the_publisher_removed_its_record(self):
        app, publisher = Provider(self.evidence), Provider(self.evidence)
        args, key = (self.tenants, *self.sign_in, "login", {"saml"}), (self.tenants, "saml")
        for side in (publisher, app):
            side.commit(side.approve(*args))
        publisher.disable(key)
        publisher.remove(key)
        app.commit(app.approve(*args))
        publisher.commit(publisher.approve(*args, lift=True))
        self.assertEqual(app.records, publisher.records)

    def test_recheck_before_commit(self):
        side = Provider(self.evidence)
        pending = side.approve(self.tenants, *self.trust, "build", self.build)
        side.evidence = replace(self.evidence, current=False)
        with self.assertRaises(PermissionError):
            side.commit(pending)
        self.assertFalse(side.records)

    def test_disable_cancels_only_that_service_even_after_reauthorization(self):
        side = Provider(self.evidence)
        old = side.approve(self.tenants, *self.sign_in, "login", {"saml"})
        other = side.approve(self.tenants, *self.trust, "build", self.build)
        side.disable((self.tenants, "saml"))
        with self.assertRaises(PermissionError):
            side.approve(self.tenants, *self.sign_in, "login", {"saml"})
        side.commit(other)
        side.commit(side.approve(self.tenants, *self.sign_in, "login", {"saml"}, lift=True))
        with self.assertRaises(PermissionError):
            side.commit(old)
        self.assertEqual(len(side.records), 2)

    def test_evidence_that_expires_between_polls_stops_the_setup(self):
        side = Provider(self.evidence, policy=["saml"])
        setup = side.approve(self.tenants, *self.sign_in, "login", {"saml"})
        self.assertTrue(side.may_proceed(setup))
        side.evidence = replace(self.evidence, current=False)
        self.assertFalse(side.may_proceed(setup))

    def test_conflict_that_appears_between_polls_stops_the_setup(self):
        for service, client in (("oidc", "login"), ("saml", "another client")):
            with self.subTest(service=service):
                side = Provider(self.evidence)
                setup = side.approve(self.tenants, *self.sign_in, "login", {"saml"})
                self.assertTrue(side.may_proceed(setup))
                side.records[self.tenants, service] = client
                self.assertFalse(side.may_proceed(setup))
                with self.assertRaises(PermissionError):
                    side.commit(setup)

    def test_decision_to_lift_a_prohibition_permits_only_its_own_setup(self):
        side = Provider(self.evidence)
        args = (self.tenants, *self.trust, "build", self.build)
        key = (self.tenants, "workload")
        side.disable(key)
        setup = side.approve(*args, lift=True)
        self.assertTrue(side.may_proceed(setup))
        self.assertIn(key, side.disabled)
        with self.assertRaises(PermissionError):
            side.approve(*args)
        side.commit(setup)
        self.assertNotIn(key, side.disabled)

    def test_failed_setup_does_not_lift_prohibition(self):
        side = Provider(self.evidence)
        args = (self.tenants, *self.trust, "build", self.build)
        side.commit(side.approve(*args))
        key = (self.tenants, "workload")
        side.disable(key)
        attempt = side.approve(*args, lift=True)
        side.evidence = replace(self.evidence, current=False)
        with self.assertRaises(PermissionError):
            side.commit(attempt)
        side.evidence = self.evidence
        with self.assertRaises(PermissionError):
            side.approve(*args)
        self.assertIn(key, side.disabled)
        side.commit(side.approve(*args, lift=True))
        self.assertNotIn(key, side.disabled)
        self.assertEqual(len(side.records), 1)

    def test_sign_in_prohibition_survives_removal_and_change_of_method(self):
        for old, new in (("saml", "oidc"), ("oidc", "saml")):
            scope = frozenset([(old, "single sign-on"), (new, "single sign-on")])
            side = Provider(replace(self.evidence, scope=scope))
            args = (self.tenants, new, "single sign-on", "login", {new})
            pending = side.approve(*args)
            side.commit(side.approve(self.tenants, old, "single sign-on", "login", {old}))
            key = (self.tenants, old)
            side.disable(key)
            with self.assertRaises(PermissionError):
                side.approve(*args, lift=True)
            side.remove(key)
            with self.assertRaises(PermissionError):
                side.approve(*args)
            side.commit(side.approve(*args, lift=True))
            with self.assertRaises(PermissionError):
                side.commit(pending)
            self.assertEqual(side.records, {(self.tenants, new): "login"})


class DesignatedServer(unittest.TestCase):
    """Which authorization server the publisher accepts for an application tenant."""

    ORIGIN = "https://payroll.example"

    @classmethod
    def accepted(cls, server, aud_tenant, *, may_designate=True, mapping=None, serves=None):
        same_origin = urlsplit(server)[:2] == urlsplit(cls.ORIGIN)[:2]
        mapped = (mapping or {}).get(aud_tenant) == server
        designated = mapped or (same_origin and may_designate)
        # `serves` is trusted operator information: one tenant, or "several".
        # A trusted mapping covers the tenant, so it also shows the assignment,
        # unless other operator information contradicts it.
        assigned_to = (serves or {}).get(server, aud_tenant if mapped else None)
        return designated and assigned_to in (aud_tenant, "several")

    def test_same_origin_issuer_of_another_tenant(self):
        p42, p99, shared = (self.ORIGIN + path for path in ("/as/P42", "/as/P99", "/as"))
        serves = {p42: "P42", p99: "P99", shared: "several"}
        self.assertTrue(self.accepted(p42, "P42", serves=serves))
        self.assertFalse(self.accepted(p99, "P42", serves=serves))
        self.assertTrue(self.accepted(shared, "P42", serves=serves))
        # Without operator information, the issuer might belong to another tenant.
        self.assertFalse(self.accepted(p42, "P42"))
        # The operator has to authorize the client to designate a server.
        self.assertFalse(self.accepted(shared, "P42", serves=serves, may_designate=False))

    def test_same_origin_server_with_a_trusted_mapping(self):
        shared, p99 = self.ORIGIN + "/as", self.ORIGIN + "/as/P99"
        serves = {shared: "several", p99: "P99"}
        # The mapping replaces the client's missing authority to designate.
        self.assertTrue(self.accepted(shared, "P42", serves=serves, may_designate=False,
                                      mapping={"P42": shared}))
        # A mapping for another tenant or another server does not.
        for mapping in ({"P99": shared}, {"P42": p99}):
            self.assertFalse(self.accepted(shared, "P42", serves=serves, may_designate=False,
                                           mapping=mapping))
        # The server's tenant assignment is still checked.
        self.assertFalse(self.accepted(p99, "P42", serves=serves, may_designate=False,
                                       mapping={"P42": p99}))

    def test_other_origin_needs_a_trusted_mapping(self):
        server = "https://as.payroll.example"
        self.assertTrue(self.accepted(server, "P42", mapping={"P42": server}))
        self.assertFalse(self.accepted(server, "P99", mapping={"P42": server}))
        self.assertFalse(self.accepted(server, "P42", serves={server: "several"}))


class OidcApproval(unittest.TestCase):
    """Approval covers every value. The publisher checks its own issuer assignment."""

    def setUp(self):
        self.registration = fixture("client-registration.json")
        (self.detail,), _ = oidc_examples()
        self.issuer = "https://login.example/AcmeStaff"
        self.issuers = {"AcmeStaff": self.issuer, "Contractors": "https://login.example/Contractors"}
        self.config = dict(issuer=self.issuer, tenant="AcmeStaff", aud_tenant="AcmeProd",
                          client_id=self.registration["client_id"])

    @staticmethod
    def may_issue_code(active_configs, issuer, registration, tenant, redirect_uri):
        # The configuration decides whether to sign in; the registration decides where to return.
        return (("oidc", issuer, registration["client_id"], tenant) in active_configs
                and redirect_uri in registration["redirect_uris"])

    def may_push(self, config, approval):
        # The application knows which issuers belong to the operator.
        return config["issuer"] in self.issuers.values() and config == approval

    def publisher_accepts(self, config, selected):
        return selected == config["tenant"] and self.issuers.get(selected) == config["issuer"]

    def test_approval_covers_every_configuration_value_before_par(self):
        self.assertTrue(self.may_push(self.config, self.config.copy()))
        for field in self.config:
            with self.subTest(field=field):
                approval = self.config.copy()
                del approval[field]
                self.assertFalse(self.may_push(self.config, approval))
                self.assertFalse(self.may_push(self.config, dict(self.config, **{field: "other"})))

    def test_approval_cannot_establish_issuer_assignment(self):
        wrong = dict(self.config, issuer=self.issuers["Contractors"])
        self.assertTrue(self.may_push(wrong, wrong.copy()))
        self.assertFalse(self.publisher_accepts(wrong, "AcmeStaff"))
        self.assertTrue(self.publisher_accepts(self.config, "AcmeStaff"))

    def test_sign_in_needs_an_active_configuration_and_a_registered_callback(self):
        client, new = self.registration, "https://payroll.example/eu/callback"
        issuer = "https://login.example"
        config = ("oidc", issuer, client["client_id"], "AcmeStaff")
        for uri in client["redirect_uris"]:
            self.assertTrue(self.may_issue_code({config}, issuer, client, "AcmeStaff", uri))
        self.assertFalse(self.may_issue_code({config}, issuer, client, "AcmeStaff", new))
        # A registration change applies to the configuration without a new setup.
        changed = dict(client, redirect_uris=[new])
        self.assertTrue(self.may_issue_code({config}, issuer, changed, "AcmeStaff", new))
        # A registered callback does not replace the configuration.
        uri = client["redirect_uris"][0]
        self.assertFalse(self.may_issue_code({config}, issuer, client, "Contractors", uri))
        self.assertFalse(self.may_issue_code({config}, self.issuer, client, "AcmeStaff", uri))
        self.assertFalse(self.may_issue_code(set(), issuer, client, "AcmeStaff", uri))
        # Neither does a SAML configuration for the same client and tenants.
        saml = {("saml", *config[1:])}
        self.assertFalse(self.may_issue_code(saml, issuer, client, "AcmeStaff", uri))


class TransactionPurpose(unittest.TestCase):
    """One callback can serve setup and sign-in if the client tracks the purpose."""

    @staticmethod
    def accepts(transactions, state, handler):
        # The purpose comes from the client's own transaction, used once.
        return transactions.pop(state, None) == handler

    def test_shared_callback_keeps_the_two_purposes_apart(self):
        for purpose, other in (("setup", "sign-in"), ("sign-in", "setup")):
            with self.subTest(purpose=purpose):
                self.assertTrue(self.accepts({"s1": purpose}, "s1", purpose))
                self.assertFalse(self.accepts({"s1": purpose}, "s1", other))
                self.assertFalse(self.accepts({"s1": purpose}, "unknown", purpose))
                used = {"s1": purpose}
                self.accepts(used, "s1", purpose)
                self.assertFalse(self.accepts(used, "s1", purpose))


class PublisherInitiatedSetup(unittest.TestCase):
    """The request can suggest a service. The requester selects issuer and tenant."""

    IDP = "https://login.example"
    SAML, OIDC = TYPE_PREFIX + "saml", TYPE_PREFIX + "oidc"

    def setUp(self):
        self.fetched = []
        # The operator's issuers and, for a per-tenant issuer, its own assignment.
        self.issuers = {self.IDP: "several", self.IDP + "/A17": "A17",
                        "https://other.example": "several"}

    def verify_issuer(self, issuer):
        # The application knows only which issuers belong to the operator.
        if issuer not in self.issuers:
            raise PermissionError

    def publisher_accepts(self, terms, selected):
        return (selected == terms["tenant"]
                and self.issuers[terms["iss"]] in ("several", selected))

    def start(self, params, admin, *, approved_in_advance=None):
        """Return the terms for the pushed request, or refuse."""
        names = [name for name, _ in params]
        if any(names.count(name) > 1 for name in ("iss", "tenant", "type")):
            raise ValueError
        values = {name: value for name, value in params if value}
        if "iss" not in values:
            raise ValueError
        if not admin.get("authenticated_after_request"):
            raise PermissionError
        # The requester selects the issuer and the tenant. Neither is prefilled.
        terms = {"iss": admin.get("iss"),
                 "tenant": admin.get("tenant"),
                 "type": values.get("type", admin.get("type")),
                 "aud_tenant": admin["aud_tenant"]}
        if terms["type"] not in (self.SAML, self.OIDC):
            raise PermissionError
        # The values in the request can only reveal a mismatch.
        for name in ("iss", "tenant"):
            if not terms[name] or values.get(name, terms[name]) != terms[name]:
                raise PermissionError
        self.verify_issuer(terms["iss"])
        self.fetched.append(terms["iss"])
        if approved_in_advance is not None:
            if terms != approved_in_advance:
                raise PermissionError
        elif not admin.get("approves"):
            raise PermissionError
        return terms

    ADMIN = {"authenticated_after_request": True, "approves": True, "aud_tenant": "P42",
             "iss": IDP, "tenant": "A17"}

    def request(self, **changes):
        values = dict({"iss": self.IDP, "tenant": "A17", "type": self.SAML}, **changes)
        return [(name, value) for name, value in values.items() if value is not None]

    def test_requester_supplies_the_tenants(self):
        self.assertEqual(self.start(self.request(), self.ADMIN), {
            "iss": self.IDP, "tenant": "A17", "type": self.SAML, "aud_tenant": "P42"})

    def test_untrusted_issuer_is_never_contacted(self):
        attacker = "https://attacker.example"
        for selected in (self.IDP, attacker):
            with self.subTest(selected=selected), self.assertRaises(PermissionError):
                self.start(self.request(iss=attacker), dict(self.ADMIN, iss=selected))
        self.assertEqual(self.fetched, [])

    def test_same_tenant_identifier_at_another_trusted_issuer(self):
        # Both issuers are known, and both have a tenant A17.
        request = self.request(iss="https://other.example")
        for selected in (self.IDP, None):
            with self.subTest(selected=selected), self.assertRaises(PermissionError):
                self.start(request, dict(self.ADMIN, iss=selected))
        self.assertEqual(self.fetched, [])

    def test_tenant_in_the_request_is_never_used(self):
        # An attacker's link names X66. The administrator entered A17 or nothing.
        for entered in ("A17", None):
            with self.subTest(entered=entered), self.assertRaises(PermissionError):
                self.start(self.request(tenant="X66"), dict(self.ADMIN, tenant=entered))
        self.assertEqual(self.fetched, [])

    def test_administrator_authenticates_and_approves_at_the_application(self):
        for missing in ("authenticated_after_request", "approves"):
            with self.subTest(missing=missing), self.assertRaises(PermissionError):
                self.start(self.request(), dict(self.ADMIN, **{missing: False}))

    def test_request_cannot_choose_the_application_tenant(self):
        terms = self.start(self.request(aud_tenant="P43", redirect_uri="https://x.example"),
                           self.ADMIN)
        self.assertEqual(terms["aud_tenant"], "P42")
        self.assertNotIn("redirect_uri", terms)

    def test_absent_and_unsupported_values(self):
        chosen = dict(self.ADMIN, tenant="A17", type=self.OIDC)
        self.assertEqual(self.start(self.request(tenant=None, type=None), chosen)["type"],
                         self.OIDC)
        with self.assertRaises(PermissionError):
            self.start(self.request(type=TYPE_PREFIX + "workload"), chosen)
        for params in (self.request(iss=None), self.request() + [("tenant", "X66")]):
            with self.subTest(params=params), self.assertRaises(ValueError):
                self.start(params, self.ADMIN)

    def test_parameter_without_a_value_is_treated_as_omitted(self):
        chosen = dict(self.ADMIN, tenant="A17", type=self.OIDC)
        self.assertEqual(self.start(self.request(tenant="", type=""), chosen),
                         self.start(self.request(tenant=None, type=None), chosen))
        for params in (self.request(iss=""), self.request() + [("tenant", "")]):
            with self.subTest(params=params), self.assertRaises(ValueError):
                self.start(params, self.ADMIN)

    def test_publisher_checks_the_tenant_of_a_per_tenant_issuer(self):
        request = self.request(iss=self.IDP + "/A17", tenant=None)
        admin = dict(self.ADMIN, iss=self.IDP + "/A17")
        terms = self.start(request, admin)
        self.assertTrue(self.publisher_accepts(terms, "A17"))
        self.assertFalse(self.publisher_accepts(terms, "A18"))
        wrong = self.start(request, dict(admin, tenant="A18"))
        self.assertFalse(self.publisher_accepts(wrong, "A18"))

    def test_issuer_is_not_contacted_before_authentication(self):
        with self.assertRaises(PermissionError):
            self.start(self.request(), dict(self.ADMIN, authenticated_after_request=False))
        self.assertEqual(self.fetched, [])

    def test_request_cannot_change_an_advance_approval(self):
        approved = {"iss": self.IDP, "tenant": "A17", "type": self.OIDC, "aud_tenant": "P42"}
        admin = dict(self.ADMIN, approves=False)
        self.assertEqual(self.start(self.request(type=self.OIDC), admin,
                                    approved_in_advance=approved), approved)
        with self.assertRaises(PermissionError):
            self.start(self.request(), admin, approved_in_advance=approved)


class SeparateApproval(unittest.TestCase):
    """Every approval is bound, limited and rechecked, whoever approves."""

    TERMS = {"issuer": "https://login.example", "tenant": "A17", "aud_tenant": "P42",
             "application": "https://payroll.example", "client_id": CLIENT}

    def test_verification_precedes_approval_at_both_providers(self):
        # Check the two schedules in the draft, including the later rechecks.
        row, = [line for line in section("rechecks").splitlines()
                if line.startswith("| Any required ownership evidence")]
        _, application, publisher = [cell.strip() for cell in row.strip("|").split("|")]
        for schedule in (application, publisher):
            self.assertIn("before requesting approval", schedule.lower())
        self.assertIn("before every step", application)
        self.assertIn("at commit", publisher)

    @staticmethod
    def approve(terms, *, approver="admin", requester="user", authority=True,
                authenticated=True, requester_shown=True, advance_users=None):
        if not (authority and authenticated):
            raise PermissionError
        approval = {"terms": dict(terms), "expires": 100, "revoked": False, "authority": True}
        if requester is None:
            if not advance_users:
                raise PermissionError
            approval["users"] = advance_users
        elif approver != requester and not requester_shown:
            raise PermissionError
        return approval

    @staticmethod
    def valid(approval, terms, now):
        return (approval is not None and approval["terms"] == terms
                and now < approval["expires"] and not approval["revoked"]
                and approval["authority"])

    def test_every_service_allows_another_administrator(self):
        for service in ("saml", "oidc", "scim", "workload"):
            with self.subTest(service=service):
                terms = dict(self.TERMS, type=TYPE_PREFIX + service)
                self.assertTrue(self.valid(self.approve(terms), terms, now=10))

    def test_approval_needs_an_authenticated_authorized_and_informed_administrator(self):
        for missing in ("authority", "authenticated", "requester_shown"):
            with self.subTest(missing=missing), self.assertRaises(PermissionError):
                self.approve(self.TERMS, **{missing: False})

    def test_changed_value_expiry_revocation_and_lost_authority(self):
        approval = self.approve(self.TERMS)
        for field in self.TERMS:
            with self.subTest(field=field):
                self.assertFalse(self.valid(approval, dict(self.TERMS, **{field: "other"}), 10))
        self.assertFalse(self.valid(approval, self.TERMS, now=100))
        for change in ({"revoked": True}, {"authority": False}):
            with self.subTest(change=change):
                self.assertFalse(self.valid(dict(approval, **change), self.TERMS, now=10))

    def bind(self, approval, setup, requester, terms, now=10):
        """Bind an advance approval when a setup reaches the point of approval."""
        if (requester is None  # failed to authenticate, so approval is never reached
                or approval.get("setup", setup) != setup or requester not in approval["users"]
                or not self.valid(approval, terms, now)):
            return False
        approval["setup"] = setup
        return True

    def test_advance_approval_requires_authentication_authority_and_permitted_users(self):
        for missing in ("authenticated", "authority", "advance_users"):
            options = dict(authenticated=True, authority=True, advance_users={"user"})
            options[missing] = False
            with self.subTest(missing=missing), self.assertRaises(PermissionError):
                self.approve(self.TERMS, requester=None, **options)

    def test_advance_approval_applies_to_the_first_matching_setup_only(self):
        approval = self.approve(self.TERMS, requester=None, advance_users={"user"})
        # Other values, another requester or an expired approval do not use it up.
        self.assertFalse(self.bind(approval, "s1", "user", dict(self.TERMS, tenant="A66")))
        self.assertFalse(self.bind(approval, "s2", "other", self.TERMS))
        self.assertFalse(self.bind(approval, "s3", "user", self.TERMS, now=100))
        self.assertFalse(self.bind(approval, "s0", None, self.TERMS))
        self.assertNotIn("setup", approval)
        self.assertTrue(self.bind(approval, "s4", "user", self.TERMS))
        # It stays with that setup, whether or not the setup succeeds.
        self.assertTrue(self.bind(approval, "s4", "user", self.TERMS))
        self.assertFalse(self.bind(approval, "s5", "user", self.TERMS))

    def steps(self, change_before, change, approver="admin"):
        # The application rechecks its approval before each step.
        approval, reached = self.approve(self.TERMS, approver=approver), []
        for step in ("par", "redeem", "poll", "commit"):
            if step == change_before:
                approval.update(change)
            if not self.valid(approval, self.TERMS, now=10):
                break
            reached.append(step)
        return reached

    def test_application_rechecks_before_every_step(self):
        steps = ["par", "redeem", "poll", "commit"]
        self.assertEqual(self.steps(None, {}), steps)
        # The same rules apply if the requester is the administrator.
        for approver in ("admin", "user"):
            for change in ({"revoked": True}, {"authority": False}, {"expires": 5}):
                for index, step in enumerate(steps):
                    with self.subTest(approver=approver, change=change, step=step):
                        self.assertEqual(self.steps(step, change, approver), steps[:index])

    def test_requester_who_approves_needs_no_introduction(self):
        self.assertTrue(self.approve(self.TERMS, approver="user", requester_shown=False))

    @staticmethod
    def may_decide(permissions, decision):
        # The approval of a setup confers no other decision.
        return decision in ("lift prohibition", "confirm configuration owner") and \
            "configure" in permissions

    def test_approval_confers_no_other_decisions(self):
        for decision in ("lift prohibition", "confirm configuration owner"):
            with self.subTest(decision=decision):
                self.assertFalse(self.may_decide(set(), decision))
                self.assertTrue(self.may_decide({"configure"}, decision))


class Publisher:
    """Authorization server state for a token response that can be deferred."""

    def __init__(self):
        self.committed, self.codes, self.pending = [], {}, {}

    def authorize(self, terms, *, approval=None, checks="pending", accepts_deferral=False,
                  requester=True):
        # A code for a pending request shows only who asked for the service.
        complete = SeparateApproval.valid(approval, terms, 10) and checks == "passed"
        if not requester or checks == "failed" or not (complete or accepts_deferral):
            return "access_denied"
        code = f"code-{len(self.codes)}"
        self.codes[code] = {"terms": terms, "approval": approval, "checks": checks,
                            "hint": accepts_deferral}
        return code

    def redeem(self, code, *, client=CLIENT, key="k1", accepts_deferral=False):
        if self.codes.get(code) is None:
            return "invalid_grant"
        if self.codes[code]["hint"] and not accepts_deferral:
            return "invalid_request"
        request, self.codes[code] = self.codes[code], None
        if request["checks"] == "failed" or request.get("denied"):
            return "invalid_grant"  # Decided between the code and its redemption.
        if request["checks"] == "passed" and request["approval"]:
            return self.finish(request, now=10) or "invalid_grant"
        deferral = f"deferral-{len(self.pending)}"
        self.pending[deferral] = dict(request, client=client, key=key, expires=1000)
        return deferral

    def approve(self, deferral):
        request = self.pending[deferral]
        if request["checks"] != "passed":
            raise PermissionError  # Verify the tenants before asking for approval.
        request["approval"] = SeparateApproval.approve(request["terms"])

    def finish(self, request, now):
        if not SeparateApproval.valid(request["approval"], request["terms"], now):
            return None
        self.committed.append(request["terms"])
        return "token"

    def poll(self, deferral, *, client=CLIENT, key="k1", now=10, available=True):
        request = self.pending.get(deferral)
        if request is None or request["client"] != client:
            return "invalid_grant"
        if request["key"] != key:
            return "invalid_dpop_proof"
        if now >= request["expires"]:
            return "expired_token"
        if request["checks"] == "failed" or request.get("denied"):
            return "access_denied"
        if request["checks"] != "passed" or not request["approval"]:
            return "authorization_pending"
        if not available:
            return "HTTP 5xx"
        self.pending[deferral] = None
        return self.finish(request, now) or "access_denied"


class DeferredTokenResponse(unittest.TestCase):
    TERMS = dict(SeparateApproval.TERMS, type=TYPE_PREFIX + "saml")

    def setUp(self):
        self.publisher = Publisher()

    def defer(self, **changes):
        code = self.publisher.authorize(self.TERMS, accepts_deferral=True, **changes)
        return self.publisher.redeem(code, accepts_deferral=True)

    def resolve(self, deferral, **changes):
        self.publisher.pending[deferral]["checks"] = "passed"
        self.publisher.approve(deferral)
        self.publisher.pending[deferral].update(changes)

    def test_commit_happens_on_a_poll_after_approval(self):
        deferral = self.defer()
        self.assertEqual(self.publisher.poll(deferral), "authorization_pending")
        self.resolve(deferral)
        self.assertEqual(self.publisher.committed, [])  # Approval alone commits nothing.
        self.assertEqual(self.publisher.poll(deferral), "token")
        self.assertEqual(self.publisher.committed, [self.TERMS])
        self.assertEqual(self.publisher.poll(deferral), "invalid_grant")
        self.assertEqual(len(self.publisher.committed), 1)

    def test_code_needs_approval_unless_the_client_accepts_deferral(self):
        approval = SeparateApproval.approve(self.TERMS)
        self.assertEqual(self.publisher.authorize(self.TERMS), "access_denied")
        self.assertEqual(self.publisher.authorize(self.TERMS, approval=approval),
                         "access_denied")  # Tenant verification is pending.
        code = self.publisher.authorize(self.TERMS, approval=approval, checks="passed")
        self.assertEqual(self.publisher.redeem(code), "token")

    def test_failed_check_or_requester_without_permission_gets_no_code(self):
        for change in ({"checks": "failed"}, {"requester": False}):
            with self.subTest(change=change):
                self.assertEqual(self.publisher.authorize(
                    self.TERMS, accepts_deferral=True, **change), "access_denied")

    def test_token_request_repeats_the_hint(self):
        code = self.publisher.authorize(self.TERMS, accepts_deferral=True)
        self.assertEqual(self.publisher.redeem(code), "invalid_request")

    def test_tenants_are_verified_before_approval(self):
        deferral = self.defer()
        with self.assertRaises(PermissionError):
            self.publisher.approve(deferral)
        self.publisher.pending[deferral]["checks"] = "passed"
        self.assertEqual(self.publisher.poll(deferral), "authorization_pending")
        self.publisher.approve(deferral)
        self.assertEqual(self.publisher.poll(deferral), "token")

    def test_earlier_approval_does_not_replace_pending_verification(self):
        deferral = self.defer(approval=SeparateApproval.approve(self.TERMS))
        self.assertEqual(self.publisher.poll(deferral), "authorization_pending")
        self.assertEqual(self.publisher.committed, [])
        self.publisher.pending[deferral]["checks"] = "passed"
        self.assertEqual(self.publisher.poll(deferral), "token")

    def test_failed_verification_ends_the_pending_request(self):
        deferral = self.defer()
        self.publisher.pending[deferral]["checks"] = "failed"
        self.assertEqual(self.publisher.poll(deferral), "access_denied")
        self.assertEqual(self.publisher.committed, [])

    def test_decision_before_redemption_yields_invalid_grant(self):
        for outcome in (dict(checks="failed"), dict(denied=True)):
            with self.subTest(outcome=outcome):
                publisher = Publisher()
                code = publisher.authorize(self.TERMS, accepts_deferral=True)
                publisher.codes[code].update(outcome)
                self.assertEqual(publisher.redeem(code, accepts_deferral=True),
                                 "invalid_grant")
                self.assertEqual(publisher.committed, [])

    def test_denial_expiry_and_revoked_approval_commit_nothing(self):
        revoked = dict(SeparateApproval.approve(self.TERMS), revoked=True)
        for change, now, error in [({"denied": True}, 10, "access_denied"),
                                   ({}, 1000, "expired_token"),
                                   ({"approval": revoked}, 10, "access_denied")]:
            with self.subTest(change=change, now=now):
                deferral = self.defer()
                self.resolve(deferral, **change)
                self.assertEqual(self.publisher.poll(deferral, now=now), error)
        self.assertEqual(self.publisher.committed, [])

    def test_deferral_code_is_bound_to_client_and_key(self):
        deferral = self.defer()
        self.resolve(deferral)
        self.assertEqual(self.publisher.poll(deferral, client="other"), "invalid_grant")
        self.assertEqual(self.publisher.poll(deferral, key=None), "invalid_dpop_proof")
        self.assertEqual(self.publisher.poll(deferral, key="k2"), "invalid_dpop_proof")
        self.assertEqual(self.publisher.committed, [])

    def test_server_failure_leaves_the_deferral_code_usable(self):
        deferral = self.defer()
        self.resolve(deferral)
        self.assertEqual(self.publisher.poll(deferral, available=False), "HTTP 5xx")
        self.assertEqual(self.publisher.committed, [])
        self.assertEqual(self.publisher.poll(deferral), "token")


class CodeConsumption(unittest.TestCase):
    """Token endpoint order for a setup code."""

    @staticmethod
    def redeem(code, *, proof="par-key", nonce=True, grant=True, recheck=True, commit=True):
        # Validate the proof and any nonce, then the grant, before consuming the code.
        if proof != "par-key":
            return "invalid_dpop_proof"
        if not nonce:
            return "use_dpop_nonce"
        if code["consumed"] or not grant:
            return "invalid_grant"
        code["consumed"] = True
        if not recheck:
            return "invalid_grant"
        return "token" if commit else "HTTP 5xx"

    def test_nonce_challenge_leaves_code_usable(self):
        code = {"consumed": False}
        self.assertEqual(self.redeem(code, nonce=False), "use_dpop_nonce")
        self.assertEqual(self.redeem(code), "token")

    def test_missing_or_mismatched_proof_precedes_code_consumption(self):
        code = {"consumed": False}
        for proof in (None, "other-key"):
            self.assertEqual(self.redeem(code, proof=proof), "invalid_dpop_proof")
            self.assertFalse(code["consumed"])

    def test_missing_proof_has_one_error(self):
        # Check the definitions in the draft, not just the modeled responses.
        self.assertIn("At the PAR and token endpoints, a missing or invalid proof results "
                      "in `invalid_dpop_proof`.", " ".join(section("par-error").split()))
        self.assertIn("proof errors in {{par-error}}", " ".join(section("token-error").split()))

    def test_failed_recheck_or_commit_consumes_code(self):
        for failure, error in (("recheck", "invalid_grant"), ("commit", "HTTP 5xx")):
            with self.subTest(failure=failure):
                code = {"consumed": False}
                self.assertEqual(self.redeem(code, **{failure: False}), error)
                self.assertEqual(self.redeem(code), "invalid_grant")


class Completion(unittest.TestCase):
    """Read the actual draft examples. Assume OAuth and service validation."""

    def setUp(self):
        self.oidc, self.result = oidc_examples()
        self.identity = self.common(self.oidc, self.result)
        self.assertIn("permits the application to commit without confirmation",
                      " ".join(OIDC.split()))

    @staticmethod
    def common(details, result):
        # The approved type and both qualified tenant identifiers.
        return {"type": details[0]["type"], **{k: result[k] for k in Tenants.__annotations__}}

    def test_response_for_another_service_is_refused(self):
        # The five common members differ only in type.
        workload, result, _ = examples(WORKLOAD)
        other = dict(result, type=self.oidc[0]["type"])
        with self.assertRaises(PermissionError):
            self.commit(workload, self.common(workload, result), lambda: other,
                        lambda _: True)

    @staticmethod
    def commit(details, expected, read, confirm, *, expired=False, local_checks=True):
        # `expired`: the access token expired after the first read.
        result = read()
        if any(result.get(k) != value for k, value in expected.items()):
            raise PermissionError
        oidc = details[0]["type"] == TYPE_PREFIX + "oidc"
        if oidc and result != expected:
            raise PermissionError  # Unknown OIDC members fail service validation.
        if not oidc or expired:
            if not confirm(result):
                raise PermissionError
        if not local_checks:
            raise PermissionError
        return result

    def test_immediate_oidc_requires_one_read_and_local_checks(self):
        reads = iter([self.result])
        result = self.commit(self.oidc, self.identity, lambda: next(reads), self.fail)
        self.assertEqual(result, self.result)
        with self.assertRaises(PermissionError):
            self.commit(self.oidc, self.identity, lambda: self.result, self.fail,
                        local_checks=False)
        for field in self.identity:
            with self.subTest(field=field), self.assertRaises(PermissionError):
                changed = dict(self.result, **{field: "other"})
                self.commit(self.oidc, self.identity, lambda: changed, self.fail)

    def test_queued_oidc_uses_original_expiry_and_rechecks_approval(self):
        # The window comes from the token response, not from a fixed lifetime.
        for expires_in, elapsed, valid, after in [
                (300, 299, True, []), (300, 300, True, ["confirm"]),
                (60, 59, True, []), (60, 60, True, ["confirm"]), (60, 30, False, [])]:
            events = []
            expired = elapsed >= expires_in
            def finish():
                return self.commit(self.oidc, self.identity,
                                   lambda: events.append("GET") or self.result,
                                   lambda _: events.append("confirm") or True,
                                   expired=expired,
                                   local_checks=valid)
            with self.subTest(expires_in=expires_in, elapsed=elapsed, valid=valid):
                if valid:
                    self.assertEqual(finish(), self.result)
                else:
                    self.assertRaises(PermissionError, finish)
                self.assertEqual(events, ["GET"] + after)

    def test_expired_oidc_needs_confirmation(self):
        with self.assertRaises(PermissionError):
            self.commit(self.oidc, self.identity, lambda: self.result,
                        lambda _: False, expired=True)

    def test_identity_only_profile_without_permission_requires_confirmation(self):
        # An illustrative profile with exactly the same result as OIDC.
        details = [dict(self.oidc[0], type="https://example.org/other-service")]
        events = []
        result = dict(self.result, type=details[0]["type"])
        self.commit(details, self.common(details, result),
                    lambda: events.append("GET") or result,
                    lambda _: events.append("confirm") or True)
        self.assertEqual(events, ["GET", "confirm"])

    def test_extra_oidc_result_member_fails_before_confirmation(self):
        with self.assertRaises(PermissionError):
            self.commit(self.oidc, self.identity, lambda: dict(self.result, extra=True),
                        self.fail)

    def test_new_configuration_requires_confirmation_and_one_read(self):
        for example in (SAML, SCIM, WORKLOAD):
            details, result, *_ = examples(example)
            expected = self.common(details, result)
            with self.subTest(type=details[0]["type"]):
                events = []
                self.commit(details, expected, lambda: events.append("GET") or result,
                            lambda _: events.append("confirm") or True)
                self.assertEqual(events, ["GET", "confirm"])
                with self.assertRaises(PermissionError):
                    self.commit(details, expected, lambda: result, lambda _: False)

    def test_late_confirmation_does_not_restart_setup(self):
        for example in (SAML, SCIM, WORKLOAD):
            details, result, *_ = examples(example)
            expected = self.common(details, result)
            with self.subTest(type=details[0]["type"]):
                events = []
                read = lambda: events.append("GET") or result
                confirm = lambda _: events.append("confirm") or True
                self.assertEqual(self.commit(details, expected, read, confirm,
                                             expired=True), result)
                self.assertEqual(events, ["GET", "confirm"])
                with self.assertRaises(PermissionError):  # The approval expired.
                    self.commit(details, expected, read, confirm, expired=True,
                                local_checks=False)


class ApiAccess(unittest.TestCase):
    """The administrators approve exact resources and scopes for one tenant pair."""

    CONFIG = "https://login.example/tenant-configuration"
    SCIM_BASE = "https://login.example/scim/v2/AcmeStaff"
    API = "https://api.login.example"

    def setUp(self):
        (self.detail,), = examples(API_ACCESS)
        # Everything the publisher offers through some service.
        self.offered = {self.API: {"directory.read", "directory.write"}}

    def valid(self, detail):
        """Decide whether the publisher accepts the authorization details."""
        locations, scope = detail.get("locations"), detail.get("scope")
        if set(detail) != {"type", "tenant", "aud_tenant", "locations", "scope"}:
            return False
        if not isinstance(locations, list) or not locations or not isinstance(scope, str):
            return False
        scopes = scope.split(" ")
        if len(set(locations)) != len(locations) or len(set(scopes)) != len(scopes):
            return False
        return all(uri in self.offered and uri not in (self.CONFIG, self.SCIM_BASE)
                   and set(scopes) <= self.offered[uri] for uri in locations)

    def test_details(self):
        self.assertTrue(self.valid(self.detail))
        self.offered |= {self.CONFIG: {"directory.read"}, self.SCIM_BASE: {"directory.read"}}
        for change in ({"locations": []}, {"locations": self.API},
                       {"locations": [self.API, self.API]}, {"scope": ""},
                       {"scope": ["directory.read"]}, {"scope": "directory.read directory.read"},
                       {"scope": "directory.read admin"}, {"locations": [self.CONFIG]},
                       {"locations": [self.API, self.SCIM_BASE]}, {"actions": ["read"]}):
            with self.subTest(change=change):
                self.assertFalse(self.valid(dict(self.detail, **change)))
        for name in ("locations", "scope"):
            with self.subTest(missing=name):
                self.assertFalse(self.valid({k: v for k, v in self.detail.items() if k != name}))

    def test_terms_for_setup_and_token_requests(self):
        text = " ".join(section("api-access-details").split())
        self.assertIn("adds two members, both REQUIRED at setup.", text)
        self.assertIn("A token request under {{access}} contains only the three common "
                      "members.", " ".join(section("comparison").split()))
        self.assertIn("Their order is not significant in comparisons.", text)
        self.assertIn("MUST NOT offer a resource or scope that gives access to the tenant "
                      "configuration endpoint or to SCIM endpoints used for user "
                      "provisioning", text)

    def test_token_request_names_the_connection_but_not_its_terms(self):
        requests = AccessTokenRequests()
        requests.connections = [dict(
            detail=self.detail, active=True, client=CLIENT, resources=self.detail["locations"],
            scopes=tuple(self.detail["scope"].split()))]
        requests.permitted = {(CLIENT, "AcmeProd", self.detail["type"])}
        common = {name: self.detail[name] for name in ("type", "tenant", "aud_tenant")}
        self.assertEqual(requests.issue(common, self.API, client=CLIENT)["scopes"],
                         ("directory.read",))
        self.assertEqual(requests.issue(common, self.API, client=CLIENT,
                                        scope="directory.write"), "invalid_scope")
        self.assertEqual(requests.issue(self.detail, self.API, client=CLIENT),
                         "invalid_authorization_details")
        # Birch is another customer of the same application.
        self.assertEqual(requests.issue(dict(common, aud_tenant="BirchProd"), self.API,
                                        client=CLIENT), "invalid_authorization_details")
        self.assertIn("token request under {{access}} contains only the three common "
                      "members", " ".join(section("comparison").split()))

    def test_administrator_sees_who_and_what(self):
        text = " ".join(section("api-access-approval").split())
        self.assertIn("The complete client identifier, and whether the publisher has "
                      "independently verified who operates that exact client.", text)
        self.assertIn("For an unverified client, it MUST mark the name, logo and tenant "
                      "identifier as supplied by the client.", text)
        self.assertIn("Each requested resource, and what each scope permits.", text)
        self.assertIn("MUST NOT commit with fewer or additional resources or scopes.", text)

    def test_commit_without_confirmation(self):
        self.assertIn("The configuration response has no additional members, and the "
                      "application MAY commit without confirmation ({{completion}}).",
                      " ".join(section("api-access-details").split()))
        self.assertIn("(here, only OpenID Connect, {{oidc-setup}}, and API access, "
                      "{{api-access-details}})", " ".join(section("completion").split()))
        self.assertIn("| API access ({{api-access}}) | Optional | Conditional |",
                      section("service-comparison"))
        self.assertIn("| API access | `locations`, `scope` | None |", section("details"))


class AccessTokenRequests(unittest.TestCase):
    """Decide whether to issue a token. The client is already authenticated."""

    ENDPOINT = "https://as.payroll.example/tenant-configuration"
    OTHER = "https://example.org/connections/devices"  # An illustrative service.
    DEVICES = "https://payroll.example/devices"

    def setUp(self):
        (self.detail,), result = examples(SCIM)
        self.base = result["scim_base_uri"]
        self.connection = dict(detail=self.detail, active=True, client=PROVISIONER,
                               resources=(self.base,), scopes=())
        self.connections = [self.connection]
        self.permitted = {(PROVISIONER, "AcmeStaff", self.detail["type"])}

    def issue(self, detail, resource, *, scope=None, client=PROVISIONER, proof="key"):
        """Return the token's restrictions, or the error code."""
        if proof is None:
            return "invalid_dpop_proof"
        values = resource if isinstance(resource, list) else [resource]
        # A parameter without a value is treated as omitted.
        if len(values) != 1 or not values[0]:
            return "invalid_target"
        resource, = values
        if set(detail) != {"type", "tenant", "aud_tenant"}:
            return "invalid_authorization_details"
        matches = [item for item in self.connections
                   if item["active"] and item["client"] == client
                   and all(item["detail"][name] == value for name, value in detail.items())]
        if (len(matches) != 1
                or (client, detail["aud_tenant"], detail["type"]) not in self.permitted):
            return "invalid_authorization_details"
        connection, = matches
        if resource not in connection["resources"]:
            return "invalid_target"
        if scope is not None and not set(scope.split(" ")) <= set(connection["scopes"]):
            return "invalid_scope"
        granted = connection["scopes"] if scope is None else tuple(scope.split(" "))
        return dict(client=client, detail=detail, resource=resource, scopes=granted, jkt=proof)

    def test_application_can_call(self):
        self.assertEqual(self.issue(self.detail, self.base),
                         dict(client=PROVISIONER, detail=self.detail, resource=self.base,
                              scopes=(), jkt="key"))
        # Any key can be used, and a lost response does not prevent another request.
        self.assertEqual(self.issue(self.detail, self.base, proof="new")["jkt"], "new")

    def test_each_changed_value_is_rejected(self):
        for change in ({"tenant": "AcmeSandbox"}, {"aud_tenant": "BirchStaff"},
                       {"type": self.OTHER}, {"tenant": "AcmeStaff", "aud_tenant": "AcmeProd"},
                       {"scim_base_uri": self.base}):
            with self.subTest(change=change):
                self.assertEqual(self.issue(dict(self.detail, **change), self.base),
                                 "invalid_authorization_details")
        for name in self.detail:
            with self.subTest(missing=name):
                without = {k: v for k, v in self.detail.items() if k != name}
                self.assertEqual(self.issue(without, self.base),
                                 "invalid_authorization_details")

    def test_one_customer_never_uses_the_access_of_another(self):
        # Payroll's tenant for Birch has its own connection from the same client.
        birch = dict(self.detail, tenant="BirchProd", aud_tenant="BirchStaff")
        base = "https://payroll.example/scim/v2/BirchProd"
        self.connections.append(dict(self.connection, detail=birch, resources=(base,)))
        self.permitted.add((PROVISIONER, "BirchStaff", self.detail["type"]))
        self.assertEqual(self.issue(birch, base)["resource"], base)
        # The application acts for Birch, but the request names Acme's tenant.
        self.assertEqual(self.issue(dict(birch, tenant="AcmeProd"), self.base),
                         "invalid_authorization_details")
        self.assertEqual(self.issue(birch, self.base), "invalid_target")

    def test_connection_of_another_client_is_never_used(self):
        other = "https://other.example/client"
        self.permitted.add((other, "AcmeStaff", self.detail["type"]))
        self.assertEqual(self.issue(self.detail, self.base, client=other),
                         "invalid_authorization_details")

    def test_applications_can_use_the_same_tenant_name(self):
        # Tenant names are assigned by each application, so they can coincide.
        other = "https://other.example/client"
        self.connections.append(dict(self.connection, client=other))
        self.permitted.add((other, "AcmeStaff", self.detail["type"]))
        for client in (PROVISIONER, other):
            with self.subTest(client=client):
                self.assertEqual(self.issue(self.detail, self.base, client=client)["client"],
                                 client)

    def test_type_and_resource_must_name_the_same_service(self):
        other = dict(self.detail, type=self.OTHER)
        self.connections.append(dict(self.connection, detail=other, resources=(self.DEVICES,)))
        self.permitted.add((PROVISIONER, "AcmeStaff", self.OTHER))
        self.assertEqual(self.issue(other, self.DEVICES)["detail"], other)
        for detail, resource in ((self.detail, self.DEVICES), (other, self.base)):
            with self.subTest(type=detail["type"]):
                self.assertEqual(self.issue(detail, resource), "invalid_target")
        self.connection["active"] = False
        self.assertEqual(self.issue(self.detail, self.base), "invalid_authorization_details")
        self.assertNotIsInstance(self.issue(other, self.DEVICES), str)

    def test_resource_must_belong_to_the_connection(self):
        for value in ("https://payroll.example/other", self.ENDPOINT, self.detail["type"],
                      self.base + "/"):
            with self.subTest(value=value):
                self.assertEqual(self.issue(self.detail, value), "invalid_target")
        for values in ([self.base, self.base], [self.base, self.DEVICES], [], [""], "", None):
            with self.subTest(values=values):
                self.assertEqual(self.issue(self.detail, values), "invalid_target")

    def test_scopes_can_only_narrow(self):
        self.assertEqual(self.issue(self.detail, self.base, scope="users"), "invalid_scope")
        self.connection["scopes"] = ("read", "write")
        self.assertEqual(self.issue(self.detail, self.base)["scopes"], ("read", "write"))
        self.assertEqual(self.issue(self.detail, self.base, scope="read")["scopes"], ("read",))
        self.assertEqual(self.issue(self.detail, self.base, scope="read admin"), "invalid_scope")

    def test_every_reason_without_a_usable_connection_looks_the_same(self):
        results = {self.issue(dict(self.detail, tenant="unknown"), self.DEVICES, scope="x")}
        self.connection["active"] = False
        results.add(self.issue(self.detail, self.DEVICES, scope="x"))
        self.connection["active"] = True
        self.permitted.clear()
        results.add(self.issue(self.detail, self.DEVICES, scope="x"))
        self.assertEqual(results, {"invalid_authorization_details"})

    def test_services_without_resources_give_no_access(self):
        for example in (examples(SAML)[0], examples(WORKLOAD)[0], oidc_examples()[0]):
            detail, = example
            common = {name: detail[name] for name in ("type", "tenant", "aud_tenant")}
            self.connections = [dict(detail=detail, active=True, client=CLIENT,
                                     resources=(), scopes=())]
            self.permitted = {(CLIENT, detail["aud_tenant"], detail["type"])}
            for resource in (self.ENDPOINT, self.base, detail["type"]):
                with self.subTest(service=detail["type"], resource=resource):
                    self.assertEqual(self.issue(common, resource, client=CLIENT),
                                     "invalid_target")

    def test_the_current_connection_decides(self):
        self.connections.clear()
        self.assertEqual(self.issue(self.detail, self.base), "invalid_authorization_details")
        # New setup after removal changed the base URI.
        moved = "https://payroll.example/scim/v3/AcmeProd"
        self.connections.append(dict(self.connection, resources=(moved,)))
        self.assertEqual(self.issue(self.detail, self.base), "invalid_target")
        self.assertEqual(self.issue(self.detail, moved)["resource"], moved)


class ConnectionAssertions(unittest.TestCase):
    """The application acts as itself. Signatures are modeled by key names."""

    NOW, SKEW = 1000, 30
    ORIGIN = "https://login.example"
    TYP = "oauth-wag+jwt"

    def setUp(self):
        self.server = AccessTokenRequests()
        self.server.setUp()
        self.base, self.connection = self.server.base, self.server.connection
        self.keys = {PROVISIONER: "app-key"}  # From each client's registration.
        self.workloads = {}  # (iss, tenant, aud_tenant) and the key of the issuer.
        self.seen = set()
        self.claims = dict(iss=self.ORIGIN, sub=self.ORIGIN, aud="https://as.payroll.example",
                           tenant="AcmeStaff", aud_tenant="AcmeProd", resource=self.base,
                           iat=1000, exp=1300, jti="1", cnf={"jkt": "dpop-key"})

    def issue(self, claims, resource=None, *, typ=TYP, key="app-key", proof="dpop-key",
              **parameters):
        """Return the token's restrictions, or the error code.

        The parameter repeats the resource claim unless the caller passes another value.
        """
        if parameters:
            return "invalid_request"
        if proof is None:
            return "invalid_dpop_proof"
        if typ != self.TYP:
            return "invalid_grant"
        if claims.get("sub") != claims.get("iss"):  # A grant from a workload.
            pair = tuple(claims.get(name) for name in ("iss", "tenant", "aud_tenant"))
            return "workload" if self.workloads.get(pair) == key else "invalid_grant"
        required = {"iss", "sub", "aud", "tenant", "aud_tenant", "resource", "iat", "exp",
                    "jti", "cnf"}
        if (not required <= set(claims) <= required | {"scope"}
                or claims["aud"] != "https://as.payroll.example"
                or not isinstance(claims["resource"], str)
                or claims["iat"] > self.NOW + self.SKEW or claims["exp"] <= self.NOW - self.SKEW
                or not 0 < claims["exp"] - claims["iat"] <= 300
                or claims["cnf"] != {"jkt": proof}
                or self.once(claims) in self.seen):
            return "invalid_grant"
        # In a JWT, tenant is the signer's tenant.
        matches = [item for item in self.server.connections
                   if item["active"] and self.keys[item["client"]] == key
                   and "{0.scheme}://{0.netloc}".format(urlsplit(item["client"])) == claims["iss"]
                   and item["detail"]["aud_tenant"] == claims["tenant"]
                   and item["detail"]["tenant"] == claims["aud_tenant"]
                   and (item["client"], claims["tenant"], item["detail"]["type"])
                   in self.server.permitted]
        if not matches:
            return "invalid_grant"
        resource = claims["resource"] if resource is None else resource
        selected = [item for item in matches if resource in item["resources"]]
        if resource != claims["resource"] or len(selected) != 1:
            return "invalid_target"
        connection, = selected
        # A token request never contains members that a service adds at setup.
        common = {name: connection["detail"][name] for name in ("type", "tenant", "aud_tenant")}
        result = self.server.issue(common, resource, scope=claims.get("scope"),
                                   client=connection["client"], proof=proof)
        if not isinstance(result, str):
            self.seen.add(self.once(claims))
        return result

    @staticmethod
    def once(claims):
        return tuple(claims[name] for name in ("iss", "tenant", "aud_tenant", "jti"))

    def test_same_access_as_client_credentials(self):
        self.assertEqual(self.issue(self.claims),
                         self.server.issue(self.server.detail, self.base, proof="dpop-key"))

    def test_no_client_identifier_or_unsigned_scope(self):
        for name in ("client_id", "client_assertion", "scope", "authorization_details"):
            with self.subTest(name=name):
                self.assertEqual(self.issue(self.claims, **{name: "value"}), "invalid_request")

    def test_each_changed_claim_is_rejected(self):
        for change in ({"iss": PROVISIONER, "sub": PROVISIONER}, {"sub": "AcmeStaff"},
                       {"iss": "https://other.example", "sub": "https://other.example"},
                       {"aud": ["https://as.payroll.example"]}, {"aud": "https://other.example"},
                       {"tenant": "BirchStaff"}, {"aud_tenant": "AcmeSandbox"},
                       {"tenant": "AcmeProd", "aud_tenant": "AcmeStaff"},  # As at setup.
                       {"resource": [self.base]}, {"exp": 1301}, {"iat": 1031},
                       {"iat": 700, "exp": 970}, {"cnf": {"jkt": "other"}}, {"cnf": {}}):
            with self.subTest(change=change):
                self.assertEqual(self.issue(dict(self.claims, **change)), "invalid_grant")
        for name in self.claims:
            with self.subTest(missing=name):
                self.assertEqual(self.issue({k: v for k, v in self.claims.items() if k != name}),
                                 "invalid_grant")

    def test_other_keys_types_and_proofs_are_rejected(self):
        self.assertEqual(self.issue(self.claims, typ="JWT"), "invalid_grant")
        # The key of Login's authorization server has the same issuer but no authority here.
        self.assertEqual(self.issue(self.claims, key="id-token-key"), "invalid_grant")
        self.assertEqual(self.issue(self.claims, proof="thief-key"), "invalid_grant")
        self.assertEqual(self.issue(self.claims, proof=None), "invalid_dpop_proof")

    def test_replay(self):
        self.assertEqual(self.issue(self.claims, proof="thief-key"), "invalid_grant")
        self.assertNotIsInstance(self.issue(self.claims), str)  # The failure used nothing.
        self.assertEqual(self.issue(self.claims), "invalid_grant")
        self.assertNotIsInstance(self.issue(dict(self.claims, jti="2")), str)

    def test_workload_grant_with_the_same_issuer_and_tenants(self):
        # Login provisions users at Payroll, and its workloads call Payroll's APIs.
        self.workloads[self.ORIGIN, "AcmeStaff", "AcmeProd"] = "workload-key"
        workload = dict(self.claims, sub="agent-7")
        self.assertEqual(self.issue(workload, key="workload-key"), "workload")
        self.assertNotIsInstance(self.issue(self.claims), str)
        # Neither key can produce the other kind.
        again = dict(self.claims, jti="2")
        self.assertEqual(self.issue(workload, key="app-key"), "invalid_grant")
        self.assertEqual(self.issue(again, key="workload-key"), "invalid_grant")
        # Without the connection, the registration does not accept the assertion either.
        self.connection["active"] = False
        for key in ("app-key", "workload-key"):
            self.assertEqual(self.issue(again, key=key), "invalid_grant")

    def test_resource_selects_the_service(self):
        devices = AccessTokenRequests.DEVICES
        other = dict(self.server.detail, type=AccessTokenRequests.OTHER)
        self.server.connections.append(dict(self.connection, detail=other, resources=(devices,)))
        # A service without permission gives no access, even to its own resource.
        for_devices = dict(self.claims, jti="2", resource=devices)
        self.assertEqual(self.issue(for_devices), "invalid_target")
        self.server.permitted.add((PROVISIONER, "AcmeStaff", other["type"]))
        # A component that forwards the request cannot redirect it to the other service.
        self.assertEqual(self.issue(self.claims, devices), "invalid_target")
        self.assertEqual(self.issue(for_devices, self.base), "invalid_target")
        self.assertEqual(self.issue(self.claims)["detail"], self.server.detail)
        self.assertEqual(self.issue(for_devices)["detail"], other)
        # Disabling one service leaves the other, and its resource is no longer accepted.
        self.connection["active"] = False
        self.assertEqual(self.issue(dict(self.claims, jti="3")), "invalid_target")
        self.assertNotIsInstance(self.issue(dict(for_devices, jti="3")), str)

    def test_both_grants_give_the_same_access_to_both_services(self):
        (api,), = examples(API_ACCESS)
        api = dict(api, tenant="AcmeProd", aud_tenant="AcmeStaff",
                   scope="directory.read directory.write")
        self.server.connections.append(dict(
            detail=api, active=True, client=PROVISIONER, resources=tuple(api["locations"]),
            scopes=tuple(api["scope"].split())))
        self.server.permitted.add((PROVISIONER, "AcmeStaff", api["type"]))
        numbers = iter(range(100))

        def request(service, scope=None):
            """Send the same request with each grant. Both must have the same result."""
            detail, resource = ((self.server.detail, self.base) if service == "scim"
                                else (api, api["locations"][0]))
            common = {name: detail[name] for name in ("type", "tenant", "aud_tenant")}
            claims = dict(self.claims, resource=resource, jti=f"m{next(numbers)}")
            if scope:
                claims["scope"] = scope
            credentials = self.server.issue(common, resource, scope=scope, proof="dpop-key")
            assertion = self.issue(claims)
            if isinstance(credentials, str):
                # Without a type, another service can still match the assertion.
                same = {"invalid_authorization_details": ("invalid_grant", "invalid_target")}
                self.assertIn(assertion, same.get(credentials, (credentials,)))
                return credentials
            self.assertEqual(assertion, credentials)
            return credentials["scopes"]

        unusable = "invalid_authorization_details"
        every = ("directory.read", "directory.write")
        self.assertEqual([request("scim"), request("api")], [(), every])
        self.assertEqual(request("api", "directory.read"), ("directory.read",))
        for service, scope in (("scim", "directory.read"), ("api", "admin")):
            self.assertEqual(request(service, scope), "invalid_scope")
        # Disabling a service affects only that service, for both grants.
        scim, directory = self.server.connections
        for connection, results in ((scim, [unusable, every]), (directory, [(), unusable])):
            connection["active"] = False
            self.assertEqual([request("scim"), request("api")], results)
            connection["active"] = True
        for connection in (scim, directory):
            connection["active"] = False
        self.assertEqual([request("scim"), request("api")], [unusable, unusable])
        # New setup with fewer scopes decides, whatever was approved before.
        self.server.connections.append(dict(directory, active=True, scopes=("directory.read",)))
        self.assertEqual(request("api"), ("directory.read",))
        self.assertEqual(request("api", "directory.write"), "invalid_scope")

    def test_request_signed_before_replacement_uses_the_new_connection(self):
        self.connection.update(active=False, scopes=("read",))
        self.server.connections.append(dict(self.connection, active=True,
                                            scopes=("read", "write")))
        self.assertEqual(self.issue(self.claims)["scopes"], ("read", "write"))
        self.assertEqual(self.issue(dict(self.claims, jti="2", scope="read"))["scopes"],
                         ("read",))
        text = " ".join(section("access-scope").split())
        self.assertIn("determines access from the connection that is active when it processes "
                      "the request, even if the application signed the request before removal "
                      "and new setup.", text)

    def test_permission_for_another_customer_is_not_a_connection(self):
        self.server.permitted.add((PROVISIONER, "BirchStaff", self.server.detail["type"]))
        self.assertEqual(self.issue(dict(self.claims, tenant="BirchStaff")), "invalid_grant")

    def test_resource_of_two_connections_selects_neither(self):
        second = self.ORIGIN + "/second-client"
        self.server.connections.append(dict(self.connection, client=second))
        self.server.permitted.add((second, "AcmeStaff", self.server.detail["type"]))
        self.keys[second] = "app-key"
        self.assertEqual(self.issue(self.claims), "invalid_target")

    def test_each_client_signs_only_for_its_own_connections(self):
        # Two clients of one application can have different keys and permissions.
        second = self.ORIGIN + "/second-client"
        devices = AccessTokenRequests.DEVICES
        other = dict(self.server.detail, type=AccessTokenRequests.OTHER)
        self.server.connections.append(dict(self.connection, detail=other, client=second,
                                            resources=(devices,)))
        self.server.permitted.add((second, "AcmeStaff", other["type"]))
        self.keys[second] = "second-key"
        for_devices = dict(self.claims, resource=devices)
        self.assertEqual(self.issue(for_devices), "invalid_target")
        self.assertEqual(self.issue(self.claims, key="second-key"), "invalid_target")
        self.assertEqual(self.issue(for_devices, key="second-key")["client"], second)

    def test_unusable_connection_looks_like_an_invalid_assertion(self):
        self.connection["active"] = False
        self.assertEqual(self.issue(self.claims), "invalid_grant")
        self.connection["active"] = True
        self.server.permitted.clear()
        self.assertEqual(self.issue(self.claims), "invalid_grant")

    def test_resource_and_scope_are_checked_after_the_signature(self):
        for change, error in (({"resource": self.base + "/"}, "invalid_target"),
                              ({"scope": "users"}, "invalid_scope")):
            with self.subTest(error=error):
                claims = dict(self.claims, **change)
                self.assertEqual(self.issue(claims), error)
                self.assertEqual(self.issue(claims, key="other-key"), "invalid_grant")

    def test_support_follows_metadata(self):
        jwt = "urn:ietf:params:oauth:grant-type:jwt-bearer"
        profile = "urn:ietf:params:oauth:grant-profile:tenant-connection"

        def supported(metadata):
            return (jwt in metadata.get("grant_types_supported", ())
                    and profile in metadata.get("authorization_grant_profiles_supported", ()))
        metadata = fixture("authorization-server-metadata.json")
        self.assertTrue(supported(metadata))
        # A server can accept grants from workloads only.
        workload = "urn:ietf:params:oauth:grant-profile:wag"
        self.assertFalse(supported(dict(metadata,
                                        authorization_grant_profiles_supported=[workload])))
        self.assertIn("An application MUST NOT send a connection assertion unless both "
                      "values are present.", " ".join(section("assertion-support").split()))
        self.assertIn("Publishers of these services MUST support client credentials.",
                      " ".join(section("access").split()))

    def test_other_jwts_are_not_connection_assertions(self):
        self.assertIn("MUST NOT accept a connection assertion as any other kind.",
                      " ".join(section("access-security").split()))
        text = " ".join(section("assertion-processing").split())
        self.assertIn("The server MUST reject a client assertion whose `typ` value is "
                      "`oauth-wag+jwt`.", " ".join(section("access-security").split()))
        self.assertIn("MUST first determine the kind. A JWT is a connection assertion if and only if `typ` is "
                      "`oauth-wag+jwt` and `sub` equals `iss`. The server MUST NOT match any "
                      "other JWT to a connection, or a connection assertion to any "
                      "registration of a workload identity provider.", text)

    @staticmethod
    def may_set_up(registered, supported):
        """Decide at PAR whether the client can obtain access after setup.

        Here the JWT grant type stands for both values that show support.
        """
        access = {"client_credentials", "urn:ietf:params:oauth:grant-type:jwt-bearer"}
        return "authorization_code" in registered and bool(access & registered & supported)

    def test_registration_needs_one_usable_grant(self):
        code, credentials, jwt = ("authorization_code", "client_credentials",
                                  "urn:ietf:params:oauth:grant-type:jwt-bearer")
        for registered, supported, result in (
                ({code, credentials}, {code, credentials}, True),
                ({code, jwt}, {code, credentials, jwt}, True),
                ({code, jwt}, {code, credentials}, False),
                ({code}, {code, credentials, jwt}, False),
                ({credentials}, {code, credentials}, False)):
            with self.subTest(registered=registered, supported=supported):
                self.assertEqual(self.may_set_up(registered, supported), result)


class SingleSignOn(unittest.TestCase):
    """An SSO configuration is any configuration that enables SSO between the pair."""

    @staticmethod
    def may_set_up(configs, peer, terms, *, lift=False):
        # Only an SSO configuration this profile committed with identical terms is reused.
        return all(config == (peer, terms, "profile")
                   or (lift and config == (peer, terms, "disabled"))
                   for config in configs if config[0] == peer)

    def test_existing_configuration_blocks_either_protocol(self):
        terms = ("saml", "https://payroll.example/sp/AcmeProd")
        committed = ("AcmeStaff", terms, "profile")
        self.assertTrue(self.may_set_up([], "AcmeStaff", ("oidc",)))
        self.assertFalse(self.may_set_up([committed], "AcmeStaff", ("oidc",)))
        other = ("saml", "https://payroll.example/sp/2")
        self.assertFalse(self.may_set_up([committed], "AcmeStaff", other))
        self.assertTrue(self.may_set_up([committed], "Contractors", ("oidc",)))
        self.assertTrue(self.may_set_up([committed], "AcmeStaff", terms))

    def test_retry_repeats_the_oidc_authorization_details(self):
        (detail,), _ = oidc_examples()
        committed = ("AcmeStaff", ("oidc", detail), "profile")
        self.assertTrue(self.may_set_up([committed], "AcmeStaff", ("oidc", dict(detail))))

    def test_configuration_using_another_protocol_blocks_setup(self):
        other = ("AcmeStaff", ("another protocol",), "manual")
        for method in ("saml", "oidc"):
            self.assertFalse(self.may_set_up([other], "AcmeStaff", (method,)))
            self.assertTrue(self.may_set_up([other], "Contractors", (method,)))

    def test_disabled_configuration_requires_lift_and_same_method(self):
        disabled = ("AcmeStaff", ("saml",), "disabled")
        for method in ("saml", "oidc"):
            self.assertFalse(self.may_set_up([disabled], "AcmeStaff", (method,)))
            self.assertEqual(self.may_set_up([disabled], "AcmeStaff", (method,), lift=True),
                             method == "saml")

    def test_manual_configuration_is_never_adopted(self):
        manual = ("AcmeStaff", ("saml", "https://payroll.example/sp/AcmeProd"), "manual")
        self.assertFalse(self.may_set_up([manual], "AcmeStaff", manual[1]))
        self.assertFalse(self.may_set_up([manual], "AcmeStaff", ("oidc",)))


class CompetingSetups(unittest.TestCase):
    """Both providers run. The publisher commits only while handling a request."""

    def setUp(self):
        self.committed = {}  # Application tenant -> [method, state]
        self.pending = {}  # Setup name -> application tenant, method and progress
        self.publisher = {}  # Application tenant -> method
        self.now = 0

    @staticmethod
    def may_commit(now, issued, lifetime=600):
        # The publisher checks this at commit, not only when it accepts the request.
        return now <= issued + lifetime

    @staticmethod
    def safe_after(received, lifetime=600):
        # The application knows only when it received the code.
        return received + lifetime

    # Every setup uses issuer login.example, publisher tenant AcmeStaff and one client,
    # so any two of them compete.
    def competitors(self, name):
        return [s for n, s in self.pending.items()
                if n != name and (s["until"] is None or self.now <= s["until"])]

    def start(self, name, aud_tenant, method):
        if self.committed or any(s["aud_tenant"] == aud_tenant for s in self.competitors(name)):
            return False
        self.pending[name] = dict(aud_tenant=aud_tenant, method=method,
                                  redeemed=False, until=None)
        return True

    def redeem(self, name, *, arrives=True):
        # The application rechecks before it sends the request.
        setup = self.pending.get(name)
        if setup is None or setup["until"] is not None or self.committed:
            return False
        if any(s["redeemed"] for s in self.competitors(name)):
            return False
        setup["redeemed"] = True  # The application has sent the token request.
        return arrives and self.publisher_commits(setup["aud_tenant"], setup["method"])

    def publisher_commits(self, aud_tenant, method):
        # One sign-in must not select two configurations. An identical retry is allowed.
        if self.publisher and self.publisher != {aud_tenant: method}:
            return False
        self.publisher[aud_tenant] = method
        return True

    def commit(self, name):
        setup = self.pending.pop(name)
        self.committed[setup["aud_tenant"]] = [setup["method"], "active"]

    def discard(self, name, *, safe_after=None):
        # A discarded setup is never committed, but can still block others.
        if safe_after is not None:
            self.pending[name].update(redeemed=True, until=safe_after)
        else:
            del self.pending[name]

    def agree(self):
        active = {t: m for t, (m, state) in self.committed.items() if state == "active"}
        return active == self.publisher

    def test_deferred_setup_cannot_outlive_another_tenants_configuration(self):
        self.assertTrue(self.start("deferred", "AcmeSandbox", "oidc"))
        self.assertTrue(self.start("other", "AcmeProd", "oidc"))
        # AcmeProd completes first. The publisher then removes it.
        self.assertTrue(self.redeem("other"))
        self.commit("other")
        self.committed["AcmeProd"][1] = "disabled"
        del self.publisher["AcmeProd"]
        self.assertFalse(self.redeem("deferred"))
        self.assertFalse(self.start("again", "AcmeSandbox", "oidc"))
        self.assertEqual(self.committed["AcmeProd"][1], "disabled")
        self.assertEqual(self.publisher, {})

    def test_one_customer_cannot_block_another(self):
        # Login never approves the request that names Acme's tenant for Birch.
        self.assertTrue(self.start("birch", "BirchProd", "oidc"))
        self.assertTrue(self.start("acme", "AcmeProd", "oidc"))
        self.assertTrue(self.redeem("acme"))
        self.commit("acme")
        self.assertTrue(self.agree())
        self.assertFalse(self.redeem("birch"))

    def test_only_one_code_is_redeemed_at_a_time(self):
        self.assertTrue(self.start("first", "AcmeProd", "oidc"))
        self.assertTrue(self.start("second", "AcmeSandbox", "oidc"))
        self.assertFalse(self.redeem("first", arrives=False))  # The request is lost.
        self.assertFalse(self.redeem("second"))
        # The outcome is unknown, so the publisher might still commit the first setup.
        self.discard("first", safe_after=self.safe_after(5))
        self.assertFalse(self.redeem("second"))
        self.assertFalse(self.pending["second"]["redeemed"])
        self.assertEqual(self.publisher, {})
        self.now = 606  # The code for the second setup arrived later and is still valid.
        self.assertTrue(self.redeem("second"))
        self.commit("second")
        self.assertTrue(self.agree())

    def test_publisher_rejects_a_conflict_after_a_lost_response(self):
        self.assertTrue(self.start("first", "AcmeProd", "oidc"))
        self.assertTrue(self.start("second", "AcmeSandbox", "oidc"))
        self.assertTrue(self.redeem("first"))  # The publisher commits. The response is lost.
        self.discard("first", safe_after=self.safe_after(5))
        self.now = 606
        self.assertFalse(self.redeem("second"))
        self.assertTrue(self.pending["second"]["redeemed"])  # Sent, but rejected.
        self.assertEqual(self.publisher, {"AcmeProd": "oidc"})
        # The application recovers by setting up AcmeProd again.
        self.discard("second")
        self.assertTrue(self.start("again", "AcmeProd", "oidc"))
        self.assertTrue(self.redeem("again"))
        self.commit("again")
        self.assertTrue(self.agree())

    def test_setup_awaiting_confirmation_blocks_the_other_method(self):
        self.assertTrue(self.start("first", "AcmeProd", "saml"))
        self.assertTrue(self.redeem("first"))
        self.assertFalse(self.start("second", "AcmeProd", "oidc"))
        self.commit("first")
        self.assertFalse(self.redeem("second"))
        self.assertTrue(self.agree())

    def test_configuration_created_while_a_setup_is_pending(self):
        self.assertTrue(self.start("deferred", "AcmeProd", "oidc"))
        self.committed["AcmeProd"] = ["saml", "active"]  # Created manually.
        self.assertFalse(self.redeem("deferred"))
        self.assertEqual(self.publisher, {})

    def test_setup_with_an_unknown_outcome_stays_pending(self):
        self.start("first", "AcmeProd", "saml")
        # The publisher issued the code at 0. The application received it at 5.
        self.discard("first", safe_after=self.safe_after(5))
        self.assertFalse(self.redeem("first"))
        for self.now, started in ((600, False), (605, False), (606, True)):
            with self.subTest(now=self.now):
                self.assertEqual(self.start("second", "AcmeProd", "oidc"), started)
                self.assertFalse(started and self.may_commit(self.now, issued=0))

    def test_expired_token_needs_the_setup_to_be_discarded(self):
        self.assertTrue(self.start("first", "AcmeProd", "saml"))
        self.assertTrue(self.redeem("first"))  # The application received the token.
        self.now = 301  # The token expired before the configuration was read.
        self.assertFalse(self.start("second", "AcmeProd", "saml"))
        # The publisher has already committed, so there is nothing to wait for.
        self.discard("first")
        self.assertTrue(self.start("second", "AcmeProd", "saml"))
        self.assertTrue(self.redeem("second"))
        self.commit("second")
        self.assertTrue(self.agree())

    def test_canceling_the_deferral_code_ends_the_wait(self):
        self.start("first", "AcmeProd", "saml")
        self.discard("first", safe_after=self.safe_after(5, lifetime=259200))
        self.assertFalse(self.start("second", "AcmeProd", "oidc"))
        self.discard("first")  # The deferral code was canceled.
        self.assertTrue(self.start("second", "AcmeProd", "oidc"))

    def test_publisher_checks_the_deadline_at_commit(self):
        # The request is accepted at 599, but the rechecks finish at 601.
        self.assertTrue(self.may_commit(599, issued=0))
        self.assertFalse(self.may_commit(601, issued=0))


class RepeatedSetup(unittest.TestCase):
    """Only identical retries preserve an active connection."""

    SAML = dict(type="saml", client=CLIENT, sp_entity_id="sp", idp_entity_id="idp",
                acs_location="acs/prod", sp_metadata_uri="md/sp", idp_metadata_uri="md/idp")
    REFRESHABLE = {"keys", "idp_sso_location", "redirect_uris"}

    @classmethod
    def decide(cls, record, proposed):
        if record is None:
            return "new"
        changed = {k for k in record.keys() | proposed.keys()
                   if record.get(k) != proposed.get(k)}
        return "reject" if changed - cls.REFRESHABLE else "identical"

    def test_new_terms_require_removal(self):
        scim = dict(type="scim", client=CLIENT, scim_base_uri="scim/prod")
        for record in (self.SAML, scim):
            self.assertEqual(self.decide(record, record.copy()), "identical")
            for field in record:
                with self.subTest(field=field):
                    proposed = dict(record, **{field: "changed"})
                    self.assertEqual(self.decide(record, proposed), "reject")
                    self.assertEqual(self.decide(None, proposed), "new")

    def test_changed_scim_response_requires_removal_on_both_sides(self):
        old = dict(type="scim", client=CLIENT, scim_base_uri="scim/prod")
        moved = dict(old, scim_base_uri="scim/new")
        # Payroll removed its record and committed. Login still has the old URI.
        self.assertEqual(self.decide(None, moved), "new")
        self.assertEqual(self.decide(old, moved), "reject")
        # After local removal at Login, Payroll can preserve its new record.
        self.assertEqual(self.decide(moved, moved), "identical")
        self.assertTrue(self.may_commit(2, 2, None, moved))

    def test_verified_refresh_does_not_authorize_a_new_location(self):
        rotated = dict(self.SAML, keys="k2", idp_sso_location="sso/2",
                       redirect_uris=("callback/2",))
        self.assertEqual(self.decide(self.SAML, rotated), "identical")
        moved = dict(rotated, acs_location="acs/change")
        self.assertEqual(self.decide(self.SAML, moved), "reject")

    def may_commit(self, approved_revision, current_revision, record, proposed):
        # A verified key refresh preserves the local revision. Removal changes it.
        decision = self.decide(record, proposed)
        if decision == "identical":
            return True
        return decision == "new" and approved_revision == current_revision

    def test_late_setup_cannot_change_another_commit(self):
        self.assertTrue(self.may_commit(0, 0, None, self.SAML))
        self.assertTrue(self.may_commit(0, 1, self.SAML, self.SAML))
        other = dict(self.SAML, sp_metadata_uri="md/other")
        self.assertFalse(self.may_commit(0, 1, self.SAML, other))

    def test_removal_does_not_revive_an_old_approval(self):
        # A connection was established and then removed after the first approval.
        self.assertFalse(self.may_commit(0, 2, None, self.SAML))
        self.assertTrue(self.may_commit(2, 2, None, self.SAML))

    def test_publisher_only_commit_allows_identical_recovery(self):
        self.assertEqual(self.decide(None, self.SAML), "new")
        self.assertEqual(self.decide(self.SAML, self.SAML), "identical")
        other = dict(self.SAML, acs_location="acs/other")
        self.assertEqual(self.decide(self.SAML, other), "reject")


class UncommittedSSO(unittest.TestCase):
    """A publisher-only record still blocks a change of method, entity or client."""

    @staticmethod
    def may_start(existing, new, *, lift=False):
        return (existing is None or
                ((existing["active"] or lift) and existing["from_setup"] and existing == new))

    def test_changes_to_an_existing_configuration_require_removal(self):
        old = dict(active=True, from_setup=True, method="saml", client=CLIENT, entity="sp/1")
        self.assertTrue(self.may_start(old, old.copy()))
        for change in (dict(method="oidc"), dict(entity="sp/2"), dict(client="other")):
            new = dict(old, **change)
            self.assertFalse(self.may_start(old, new))
            self.assertTrue(self.may_start(None, new))  # After explicit removal.

    def test_lift_applies_only_to_configurations_from_setup(self):
        for changes in (dict(active=False, from_setup=True), dict(active=True, from_setup=False)):
            old = dict(method="saml", **changes)
            self.assertFalse(self.may_start(old, old.copy()))
            self.assertEqual(self.may_start(old, old.copy(), lift=True), old["from_setup"])


class AttributeRelease(unittest.TestCase):
    """Two SSO configurations share one client registration."""

    CLAIMS = {"profile": {"name", "given_name", "family_name"},
              "email": {"email", "email_verified"},
              "phone": {"phone_number", "phone_number_verified"}}
    ACME, CONTOSO = ("A17", "P42"), ("A66", "P99")

    def released(self, decisions, config, scopes):
        # Scopes select claims; the decision for this configuration permits them.
        requested = set().union(*(self.CLAIMS.get(s, set()) for s in scopes))
        return requested & decisions.get(config, set())

    def setUp(self):
        self.scopes = fixture("client-registration.json")["scope"].split()
        self.assertIn("openid", self.scopes)

    def test_a_registered_scope_releases_nothing(self):
        self.assertEqual(self.released({}, self.ACME, self.scopes), set())

    def test_an_administrator_can_permit_some_claims_of_a_scope(self):
        decisions = {self.ACME: {"email", "family_name"}}
        self.assertEqual(self.released(decisions, self.ACME, self.scopes), {"email"})
        self.assertEqual(self.released(decisions, self.ACME, [*self.scopes, "profile"]),
                         {"email", "family_name"})

    def test_a_new_scope_adds_nothing(self):
        decisions = {self.ACME: {"email"}}
        self.assertEqual(self.released(decisions, self.ACME, [*self.scopes, "phone"]),
                         {"email"})

    def test_a_decision_covers_one_configuration(self):
        decisions = {self.ACME: {"email", "name"}, self.CONTOSO: {"email"}}
        scopes = [*self.scopes, "profile"]
        self.assertEqual(self.released(decisions, self.ACME, scopes), {"email", "name"})
        self.assertEqual(self.released(decisions, self.CONTOSO, scopes), {"email"})
        del decisions[self.CONTOSO]
        self.assertEqual(self.released(decisions, self.CONTOSO, scopes), set())


class PublisherSamlIsolation(unittest.TestCase):
    """Only the configuration's two tenants can yield assertions accepted for it."""

    ISSUER = "https://login.example/saml"  # shared by A17 and A66
    AUDIENCE = "https://payroll.example/sp"
    ACS = "https://payroll.example/acs"

    @staticmethod
    def accepted_for(configs, issuer, audience, acs, key):
        # The configurations whose checks an assertion from this configuration passes.
        return [r for r in configs
                if (r["issuer"], r["audience"], r["acs"]) == (issuer, audience, acs)
                and key in r["keys"]]

    def may_configure(self, configs, tenants, issuer, audience, acs, key):
        # Applies to every configuration, including a manual one. A removed one
        # counts until the application is known to have removed it too.
        held = [r for r in configs
                if r.get("state") != "removed" or not r.get("peer_removed")]
        return all((r["tenant"], r["aud_tenant"]) == tenants for r in
                   self.accepted_for(held, issuer, audience, acs, key))

    def test_manual_configuration_cannot_mimic_another_tenants_configuration(self):
        configs = [{"tenant": "A17", "aud_tenant": "P42", "issuer": self.ISSUER,
                   "audience": self.AUDIENCE, "acs": self.ACS, "keys": {"k1"}}]
        values = (self.AUDIENCE, self.ACS)
        own, other = ("A17", "P42"), ("A66", "P99")
        self.assertFalse(
            self.may_configure(configs, other, self.ISSUER, *values, "k1"))
        self.assertTrue(
            self.may_configure(configs, own, self.ISSUER, *values, "k1"))
        # A distinct issuer or signing key yields assertions the configuration rejects.
        self.assertTrue(self.may_configure(
            configs, other, self.ISSUER + "/A66", *values, "k1"))
        self.assertTrue(
            self.may_configure(configs, other, self.ISSUER, *values, "k2"))

    def test_removed_configuration_still_blocks_other_tenants(self):
        application = [{"tenant": "A17", "aud_tenant": "P42", "issuer": self.ISSUER,
                        "audience": self.AUDIENCE, "acs": self.ACS, "keys": {"k1"}}]
        values = (self.ISSUER, self.AUDIENCE, self.ACS, "k1")
        # The application would sign any user with these values in to P42.
        selected, = self.accepted_for(application, *values)
        self.assertEqual(selected["aud_tenant"], "P42")
        removed = dict(application[0], state="removed")
        self.assertTrue(self.may_configure([removed], ("A17", "P42"), *values))
        for tenants in (("A66", "P99"), ("A66", "P42"), ("A17", "P99")):
            with self.subTest(tenants=tenants):
                self.assertFalse(self.may_configure([removed], tenants, *values))
                self.assertTrue(self.may_configure([removed], tenants, *values[:2],
                                                   self.ACS + "/P99", "k1"))
                self.assertTrue(self.may_configure([removed], tenants, *values[:3], "k2"))
                self.assertTrue(self.may_configure([dict(removed, peer_removed=True)],
                                                   tenants, *values))
                # The metadata for the removed configuration may not add k2 later.
                rotated = dict(removed, keys={"k1", "k2"})
                self.assertFalse(self.may_configure([rotated], tenants, *values[:3], "k2"))


class AccountBindings(unittest.TestCase):
    """An account binding authorizes sign-in only through its own configuration."""

    def setUp(self):
        self.configs = {1: {"tenant": "A17", "keys": {"k1"}},
                       2: {"tenant": "A66", "keys": {"k9"}}}
        self.bindings = {(1, "alice"): "account-7"}
        self.next_config_id = 3

    def sign_in(self, config_id, subject, key):
        config = self.configs.get(config_id)
        if config is None or config.get("disabled") or key not in config["keys"]:
            return None
        # Bindings are keyed by configuration; the subject keeps its own meaning.
        return self.bindings.get((config_id, subject))

    def rotate(self, config_id, key):
        # A verified key rotation keeps the same configuration.
        self.configs[config_id]["keys"] = {key}

    def set_up(self, tenant, keys):
        # A new setup is a new configuration, even between the same tenants.
        # Identifiers are never reused, even after removal.
        config_id = self.next_config_id
        self.next_config_id += 1
        self.configs[config_id] = {"tenant": tenant, "keys": set(keys)}
        return config_id

    def finish_setup(self, tenant, keys):
        # The application reuses an active configuration and otherwise creates one.
        for config_id, config in self.configs.items():
            if config["tenant"] == tenant:
                return config_id
        return self.set_up(tenant, keys)

    def test_replacement_preserves_bindings_after_identical_setup(self):
        self.configs[1]["disabled"] = True
        self.assertIsNone(self.sign_in(1, "alice", "k1"))
        # The replacement gets a new configuration ID at commit.
        old = self.configs.pop(1)
        new = self.set_up(old["tenant"], old["keys"])
        for config, subject in list(self.bindings):
            if config == 1:
                self.bindings[new, subject] = self.bindings.pop((config, subject))
        self.assertIsNone(self.sign_in(1, "alice", "k1"))
        self.assertEqual(self.sign_in(new, "alice", "k1"), "account-7")

    def test_local_disablement_while_sign_in_is_in_progress(self):
        self.assertIn("MUST refuse sign-in", " ".join(section("sso-disable").split()))
        self.assertEqual(self.sign_in(1, "alice", "k1"), "account-7")
        # The peer has already issued a valid assertion or ID Token.
        self.configs[1]["disabled"] = True
        self.assertIsNone(self.sign_in(1, "alice", "k1"))
        del self.configs[1]
        self.assertIsNone(self.sign_in(1, "alice", "k1"))

    def test_relinking_depends_on_who_removed_the_configuration(self):
        # Only the publisher removed its configuration; the application still has one.
        config_id = self.finish_setup("A17", {"k1"})
        self.assertEqual(self.sign_in(config_id, "alice", "k1"), "account-7")
        del self.configs[1]
        config_id = self.finish_setup("A17", {"k1"})
        self.assertIsNone(self.sign_in(config_id, "alice", "k1"))

    def test_same_name_id_through_another_configuration(self):
        self.assertEqual(self.sign_in(1, "alice", "k1"), "account-7")
        self.assertIsNone(self.sign_in(2, "alice", "k9"))

    def test_verified_key_rotation_keeps_bindings(self):
        self.rotate(1, "k2")
        self.assertEqual(self.sign_in(1, "alice", "k2"), "account-7")

    def test_recreated_configuration_inherits_no_bindings(self):
        del self.configs[1]
        config_id = self.set_up("A17", {"k1"})
        self.assertIsNone(self.sign_in(config_id, "alice", "k1"))

    def test_recreated_only_configuration_inherits_no_bindings(self):
        self.configs.clear()
        config_id = self.set_up("A17", {"k1"})
        self.assertIsNone(self.sign_in(config_id, "alice", "k1"))

    def test_recreated_latest_configuration_inherits_no_bindings(self):
        self.bindings[(2, "bob")] = "account-9"
        self.assertEqual(self.sign_in(2, "bob", "k9"), "account-9")
        del self.configs[2]
        config_id = self.set_up("A66", {"k9"})
        self.assertIsNone(self.sign_in(config_id, "bob", "k9"))


class AcsAttribution(unittest.TestCase):
    """The identity provider registers only locations attributed to the tenant."""

    @staticmethod
    def attributed(listed, tenant, *, tenant_metadata=None, operator_map=None):
        # A listing in shared metadata attributes nothing by itself.
        if tenant_metadata == tenant:
            return set(listed)
        return {loc for loc in listed if (operator_map or {}).get(loc) == tenant}

    def test_shared_listing_alone_attributes_nothing(self):
        p42, p99 = "https://payroll.example/acs/P42", "https://payroll.example/acs/P99"
        self.assertEqual(self.attributed({p42, p99}, "P42"), set())
        self.assertEqual(self.attributed({p42}, "P42", tenant_metadata="P42"), {p42})
        self.assertEqual(self.attributed({p42, p99}, "P42", operator_map={p42: "P42"}),
                         {p42})


class ReturnedAcsLocation(unittest.TestCase):
    """The application commits exactly one approved location."""

    PROD, PROD_EU, SANDBOX = (
        f"https://payroll.example/acs/{name}"
        for name in ("AcmeProd", "AcmeProd-eu", "AcmeSandbox")
    )

    def setUp(self):
        # Metadata shared by two tenants, with the bindings of each location.
        self.metadata = {self.PROD: {"HTTP-POST", "HTTP-Artifact"},
                         self.PROD_EU: {"HTTP-POST"}, self.SANDBOX: {"HTTP-POST"}}
        self.serves = {self.PROD: "AcmeProd", self.PROD_EU: "AcmeProd", self.SANDBOX: "AcmeSandbox",
                       "https://payroll.example/acs/unlisted": "AcmeProd"}

    def qualifies(self, location, tenant, binding):
        return (isinstance(location, str) and location.startswith("https://")
                and binding == "HTTP-POST" and binding in self.metadata.get(location, ())
                and self.serves.get(location) == tenant)

    def register(self, tenant, default, binding="HTTP-POST", *, registered=None):
        if registered:  # From an active or disabled connection.
            return self.commit(registered, tenant)
        if self.qualifies(default, tenant, binding):
            return default
        for location in self.metadata:
            if self.qualifies(location, tenant, "HTTP-POST"):
                return location
        raise PermissionError

    def commit(self, returned, tenant):
        if not self.qualifies(returned, tenant, "HTTP-POST"):
            raise PermissionError
        return returned

    def confirm_and_commit(self, returned, tenant, confirm):
        self.commit(returned, tenant)
        confirm()
        # Recheck the assignments locally, without another GET.
        return self.commit(returned, tenant)

    def test_assignment_changed_during_confirmation(self):
        self.assertEqual(self.confirm_and_commit(self.PROD, "AcmeProd", lambda: None),
                         self.PROD)
        with self.assertRaises(PermissionError):
            self.confirm_and_commit(self.PROD, "AcmeProd",
                                    lambda: self.serves.update({self.PROD: "AcmeSandbox"}))
        self.setUp()
        with self.assertRaises(PermissionError):
            self.confirm_and_commit(self.PROD, "AcmeProd",
                                    lambda: self.metadata.pop(self.PROD))

    def destination(self, registered, *, url=None, index=None, default=None,
                    binding="HTTP-POST", default_binding="HTTP-POST"):
        """Return where the identity provider sends an assertion, if anywhere."""
        # Each index selects a location and a binding. Index 4 repeats a location.
        indexed = {1: (self.PROD, "HTTP-POST"), 2: (self.PROD_EU, "HTTP-POST"),
                   3: (self.SANDBOX, "HTTP-POST"), 4: (self.PROD, "HTTP-Artifact")}
        # SAML permits the default if the index is missing or invalid.
        location, selected = (url, binding) if url else indexed.get(
            index, (default, default_binding))
        listed = "HTTP-POST" in self.metadata.get(location, ())
        return location if location == registered and selected == "HTTP-POST" and listed \
            else None

    def test_request_cannot_select_another_binding(self):
        registered = self.commit(self.PROD, "AcmeProd")  # The metadata lists both bindings.
        self.assertEqual(self.destination(registered, index=1), self.PROD)
        for request in (dict(index=4), dict(url=self.PROD, binding="HTTP-Artifact"),
                        dict(default=self.PROD, default_binding="HTTP-Artifact")):
            with self.subTest(request=request):
                self.assertIsNone(self.destination(registered, **request))

    def test_binding_removed_during_confirmation(self):
        with self.assertRaises(PermissionError):
            self.confirm_and_commit(self.PROD, "AcmeProd",
                                    lambda: self.metadata[self.PROD].discard("HTTP-POST"))

    def test_identity_provider_sends_only_to_registered_location(self):
        registered = self.PROD
        for request in (dict(url=self.PROD), dict(index=1), dict(default=self.PROD),
                        dict(index=9, default=self.PROD)):
            with self.subTest(request=request):
                self.assertEqual(self.destination(registered, **request), self.PROD)
        # SANDBOX serves another tenant. PROD_EU serves this tenant but is not registered.
        for request in (dict(url=self.SANDBOX), dict(index=3), dict(default=self.SANDBOX),
                        dict(index=9, default=self.SANDBOX), dict(url=self.PROD_EU),
                        dict(index=2)):
            with self.subTest(request=request):
                self.assertIsNone(self.destination(registered, **request))

    def test_location_removed_from_the_metadata_receives_nothing(self):
        registered = self.commit(self.PROD, "AcmeProd")
        del self.metadata[self.PROD]
        self.assertIsNone(self.destination(registered, url=self.PROD))
        self.assertIsNone(self.destination(registered, url=self.PROD_EU))

    def test_qualifying_default_wins_over_first_eligible_location(self):
        registered = self.register("AcmeProd", self.PROD_EU)
        self.assertEqual(registered, self.PROD_EU)
        self.assertEqual(self.destination(registered, default=self.PROD_EU), self.PROD_EU)

    def test_changed_default_does_not_block_a_retry_or_restoration(self):
        registered = self.register("AcmeProd", self.PROD)
        # The application makes another qualifying location the default.
        self.assertEqual(self.register("AcmeProd", self.PROD_EU), self.PROD_EU)
        self.assertEqual(self.register("AcmeProd", self.PROD_EU, registered=registered),
                         self.PROD)
        # A location that no longer qualifies requires removal first.
        del self.metadata[self.PROD]
        with self.assertRaises(PermissionError):
            self.register("AcmeProd", self.PROD_EU, registered=registered)
        self.assertEqual(self.register("AcmeProd", self.PROD_EU), self.PROD_EU)

    def test_ineligible_default_requires_explicit_destination(self):
        for default, binding in ((self.SANDBOX, "HTTP-POST"), (self.PROD_EU, "HTTP-Artifact")):
            self.metadata[default].add(binding)
            registered = self.register("AcmeProd", default, binding)
            self.assertEqual(registered, self.PROD)
            self.assertIsNone(self.destination(registered, default=default, default_binding=binding))
            self.assertEqual(self.destination(registered, index=1, default=default,
                                              default_binding=binding), self.PROD)
        with self.assertRaises(PermissionError):
            self.register("BirchProd", self.PROD)

    def test_commits_the_returned_location(self):
        _, result = examples(SAML)
        self.assertEqual(self.commit(result["acs_location"], result["aud_tenant"]),
                         self.PROD)

    def test_location_needs_the_http_post_binding(self):
        self.metadata[self.PROD_EU] = {"HTTP-Artifact"}
        self.assertEqual(self.commit(self.PROD, "AcmeProd"), self.PROD)
        with self.assertRaises(PermissionError):
            self.commit(self.PROD_EU, "AcmeProd")

    def test_rejects_unusable_locations(self):
        for returned in ([], [self.PROD], {self.PROD: True}, [self.PROD, self.PROD_EU],
                         self.SANDBOX, None, "http://payroll.example/acs/AcmeProd",
                         "https://payroll.example/acs/unlisted"):
            with self.subTest(returned=returned), self.assertRaises(PermissionError):
                self.commit(returned, "AcmeProd")


class ReviewedRequirements(unittest.TestCase):
    """Requirements that are easy to weaken while editing."""

    RULES = (
        ("terminology",
         "Another attempt is a new setup and needs its own approval."),
        ("sso-configurations",
         "An SSO configuration is any configuration that enables single sign-on "
         "between two tenants, regardless of the sign-in protocol and of how it "
         "was created. A disabled configuration still counts, but password login "
         "does not."),
        ("restoration",
         "The prohibition remains in effect for all other setups until the provider "
         "commits. Only then does the decision lift the prohibition."),
        ("acs-delivery",
         "The following requirements apply to assertions for this connection."),
        ("separate-approval",
         "Separate approval and advance approval are each OPTIONAL."),
        ("overview",
         "At each provider, an administrator approves the service."),
        ("separate-approval",
         "In both cases, the provider MUST actively authenticate the approving "
         "administrator and verify the administrator's authority ({{admin-approval}})."),
        ("separate-approval",
         "An administrator approves the service before setup starts. The provider MUST "
         "tell the administrator who can use the approval."),
        ("separate-approval",
         "At the approval step, the provider MUST bind an unused advance approval to the "
         "setup if the requester is authorized to use it and all approved terms match "
         "({{admin-approval}}). A mismatch leaves the approval available. Once bound, "
         "the approval MUST NOT be reused, even if setup fails or is abandoned."),
        ("deferral-request",
         "The server validates and consumes the code at redemption ({{token-request}})."),
        ("rechecks",
         "| Existing configuration, any existing connection and its client, and any "
         "local prohibition permit setup. | Before every step | At authorization and at "
         "commit |"),
        ("rechecks",
         "If a check fails after PAR, the publisher returns `access_denied` at the "
         "authorization endpoint ({{authorization-errors}}) or on a poll ({{polling}})."),
        ("token-request",
         "If the grant is valid, the server consumes the code."),
        ("token-request",
         "If the server defers the token response, it performs these checks and commits "
         "only when it processes a qualifying poll ({{polling}})."),
        ("completion",
         "With or without confirmation, the application MUST perform the checks in "
         "{{rechecks}} when it commits the configuration."),
        ("connection-state",
         "A provider identifies a connection by its `type` and both qualified tenant "
         "identifiers."),
        ("connection-state",
         "Each provider independently determines whether the connection is active or "
         "disabled."),
        ("connection-state",
         "Knowledge of the qualified tenant identifiers does not authenticate a caller."),
        ("update",
         "If the provider has no connection with the requested `type` and both qualified "
         "tenant identifiers, the setup is new."),
        ("update",
         "For a disabled connection, the provider MUST follow {{restoration}}."),
        ("update",
         "Verified key rotation, other changes permitted by a metadata refresh "
         "({{metadata-refresh}}), and changes to registered redirect URIs do not count "
         "as differences."),
        ("update",
         "Each provider MUST compare the client, authorization details ({{details}}), "
         "verified identifiers and endpoints, including values in referenced metadata "
         "and the configuration response."),
        ("update",
         "each provider MUST reject setup if the proposed terms differ from its "
         "connection, whether active or disabled."),
        ("update",
         "Changing terms requires removal at each provider that still has the connection, "
         "followed by a new setup."),
        ("update",
         "Providers MUST NOT adopt unrelated or manually created configurations."),
        ("changes-after-approval",
         "The active connection already has exactly the approved values."),
        ("changes-after-approval",
         "The changes are permitted metadata changes ({{metadata-refresh}})."),
        ("commit-deadlines",
         "For these rules, a setup is pending from the time the application sends the pushed "
         "authorization request until the application commits it or, if the application "
         "abandons it, until the publisher can no longer commit it."),
        ("commit-deadlines",
         "If a token request or poll is outstanding or its outcome is unknown, the "
         "application assumes that the publisher can still commit an abandoned setup for "
         "the corresponding period."),
        ("recovery",
         "To **restart**, the client abandons setup, waits if required ({{commit-deadlines}}) and starts "
         "a new authorization with the same details and fresh approval."),
        ("recovery",
         "| Code redemption response lost or HTTP 5xx | The publisher might have "
         "committed. Restart. |"),
        ("recovery",
         "| PAR response lost or HTTP 5xx | Repeat PAR in the same setup with a new "
         "DPoP proof for the same key and a new client assertion. |"),
        ("recovery",
         "| Poll response lost or HTTP 5xx | Poll again with the same deferral code. "
         "On `invalid_grant` the publisher might have committed. Restart in that case. |"),
        ("polling",
         "The cancellation request requires the same client authentication as a poll and a "
         "DPoP proof for the same key"),
        ("recovery",
         "| Identical retry approved | Preserve the active connection ({{update}}). |"),
        ("metadata-refresh",
         "Without a new authorization, a refresh MUST NOT change any other endpoint of "
         "the connection, including the registered ACS location ({{saml-refresh}}), or "
         "any identifier or tenant assignment."),
        ("disable",
         "Each provider MUST allow a connection to be reviewed, disabled, and removed "
         "locally."),
        ("disable",
         "When a provider disables or removes a connection, it MUST do the following:"),
        ("disable",
         "The connections and grants of unrelated services are not affected."),
        ("restoration",
         "Removing the disabled connection leaves the prohibition in place."),
        ("restoration",
         "Removing an active connection creates no prohibition."),
        ("restoration",
         "Restoration requires a new setup. A provider MUST NOT resume canceled work or "
         "reactivate a disabled connection."),
        ("polling",
         "It MUST then make the checks and commit as described in {{token-request}} "
         "before it returns the token response ({{token-response}})."),
        ("access-processing",
         "In a request with a connection assertion, the parameter equals the `resource` claim."),
        ("api-access-details",
         "so a connection cannot give different scopes at different resources."),
        ("api-access-permission",
         "All other requirements for the client apply, including those for its origin, "
         "redirect URIs and keys."),
        ("access-processing",
         "An active connection matches both tenants ({{comparison}})."),
        ("access-scope",
         "MUST name one of its tenants only when acting for that tenant and MUST "
         "prevent one of its tenants from causing it to use another tenant's connection."),
        ("client-auth",
         "The authorization server MUST reject a replayed client assertion."),
        ("accounts",
         "The application MUST preserve existing bindings on an identical retry, "
         "on restoration under {{restoration}}, and on permitted metadata changes."),
        ("scim-accounts",
         "the publisher MUST preserve the association of those accounts and groups "
         "with the replacement connection."),
        ("saml-response",
         "`acs_location` MUST be a string containing the exact HTTPS URL"),
        ("acs",
         "If the identity provider has no connection of this type between the tenants, "
         "it MUST register the metadata default ACS (Section 2.2.3 of {{SAML2-METADATA}}) "
         "if that ACS qualifies."),
        ("acs",
         "If it already has such a connection, active or disabled, the identity provider "
         "MUST keep the registered location, even if the metadata default has changed. If "
         "the registered location no longer qualifies, the identity provider MUST reject "
         "setup until the connection is removed ({{update}})."),
        ("accounts",
         "Except on restoration ({{restoration}}), a binding MUST NOT authorize sign-in "
         "under another SSO configuration unless independently established there."),
        ("scim-permissions",
         "Authorization of these changes ends when the publisher disables or removes the "
         "connection. Restoration ({{restoration}}) does not renew it."),
        ("recovery",
         "| Confirmation refused or an approved value changed | Do not commit. Different "
         "terms require removal at each provider that still has the connection "
         "({{update}}). |"),
        ("acs-delivery",
         "the application MUST explicitly select the registered HTTP POST endpoint "
         "in the request."),
        ("scim-accounts",
         "They stay with that connection while it is active at the publisher, even if "
         "the application removes the connection and sets it up again."),
        ("scim-accounts",
         "After removing the connection, the publisher MUST NOT treat "
         "earlier accounts or groups as provisioned through a new connection unless both "
         "conditions hold:"),
        ("workload-disable",
         "The application MUST reject a registration if a grant could also match another "
         "active or disabled registration, other than the registration being preserved "
         "or replaced."),
        ("profiles",
         "Control of a connection does not establish who owns a tenant ({{ownership}})."),
        ("evidence",
         "Before relying on information that identifies a tenant differently, the "
         "provider MUST verify from trusted operator information that both identifiers "
         "designate the same tenant."),
        ("saml-refresh",
         "A provider MUST NOT use retrieved metadata that fails validation. Neither a "
         "retrieval failure nor a validation failure changes the retrieval time or expiration"),
        ("scim-accounts",
         "MUST distinguish the accounts and groups provisioned through a connection from those "
         "provisioned through another connection or by other means."),
        ("workload-disable",
         "MUST reject every grant that does not match an active registration"),
        ("token-request",
         "validate the DPoP proof, including its key, and any nonce before it consumes the "
         "authorization code. The code remains usable after a nonce challenge."),
        ("token-request",
         "After consuming the code and before issuing a token, it MUST perform the checks"),
        ("token-request",
         "Once consumed, the code remains unusable even if a later check or the commit fails."),
        ("completion",
         "It MUST NOT commit a canceled setup."),
        ("completion",
         "only when all three conditions hold at the time of the commit"),
        ("connection-state",
         "A connection established after removal or in place of a disabled connection is a new "
         "connection, even if these values are the same."),
        ("connection-state",
         "A provider MUST NOT have more than one active connection for each combination of "
         "`type` and both qualified tenant identifiers."),
        ("connection-state",
         "MUST reject an attempt by a different client to replace the binding or to create a "
         "parallel connection."),
        ("update",
         "the provider MUST preserve the existing connection. On this identical retry, the publisher "
         "returns the configuration that it committed"),
        ("changes-after-approval",
         "a provider MUST reject the commit if its connection was created or changed after "
         "approval, even if someone restored the earlier values. After such a change, the "
         "application also MUST NOT send the pushed authorization request."),
        ("competing",
         "The application MUST serialize competing setups at the step shown. Once one "
         "setup takes that step, the other MUST wait there while the first remains pending"),
        ("competing",
         "| Same service for the same tenant pair | Before PAR | "
         "| Any two SSO methods for the same tenant pair | Before PAR |"),
        ("competing",
         "| SSO for different application tenants with the same issuer and publisher "
         "tenant, sharing an OIDC client ID or SAML service provider entity ID | "
         "Before sending the first token request to redeem the code |"),
        ("competing",
         "The application MUST abandon the waiting setup if it cannot redeem its code "
         "within 600 seconds of receiving it."),
        ("competing",
         "These rules apply even if several requesters start setup at the same time."),
        ("commit-deadlines",
         "The application MUST NOT commit an abandoned setup and MUST limit how long "
         "it waits for a code."),
        ("commit-deadlines",
         "An `invalid_grant` response to a poll also ends the wait, because the publisher "
         "has already committed or can no longer commit."),
        ("restoration",
         "MUST replace the disabled connection when it commits the new setup on identical terms ({{update}}). If the commit "
         "fails, the connection remains disabled."),
        ("polling",
         "A poll that is already in progress can still result in a commit after the client "
         "abandons the setup"),
        ("tenant-substitution",
         "The publisher's administrator might therefore be the only one who can notice a wrong "
         "application tenant."),
        ("tenant-substitution",
         "Approval at both providers does not show that the same customer owns both tenants"),
        ("tenant-substitution",
         "The following measures limit this risk but do not remove it:"),
        ("evidence",
         "Each provider MUST obtain its own administrator's approval of the service for the "
         "exact values of both qualified tenant identifiers"),
        ("evidence",
         "Even if ownership evidence ({{ownership}}) is not required, a provider MUST stop "
         "setup if an independently verified source shows that different customers own the "
         "two tenants."),
        ("evidence",
         "the provider MUST verify from trusted operator information that both identifiers "
         "designate the same tenant."),
        ("ownership",
         "A provider MUST verify from ownership evidence that the same customer owns both "
         "tenants if the service or the provider's own policy requires it."),
        ("ownership",
         "The provider MUST complete this verification before it asks an administrator to "
         "approve the service, including in advance ({{separate-approval}}) or during "
         "deferral ({{deferral}})."),
        ("ownership",
         "If it cannot obtain sufficient and valid evidence, setup fails. The provider MUST "
         "NOT rely on the administrators' approvals instead."),
        ("deferral-request",
         "the server MAY issue a code while approval or the verification of required "
         "ownership evidence ({{ownership}}) is pending."),
        ("ownership",
         "and a person's confirmation of a particular tenant pair MUST NOT be used as "
         "ownership evidence."),
        ("workload-verification",
         "This service requires ownership evidence ({{ownership}})."),
        ("admin-approval",
         "both providers, and both qualified tenant identifiers. Any name that the provider "
         "shows for the peer tenant and has not verified MUST be marked as unverified."),
        ("admin-approval",
         "Whether the provider has verified that the same customer owns both tenants"),
        ("separate-approval",
         "MUST identify the requester to that administrator"),
        ("initiation-request",
         "The requester MUST select the publisher and enter its tenant, or select a "
         "qualified tenant identifier that the application already associates with the "
         "application tenant. The application MUST NOT fill in or suggest these values from "
         "the request. It MUST stop if the `iss` or `tenant` value in the request differs "
         "from this selection."),
        ("discovery",
         "it MUST verify from trusted operator information, such as an application catalog, "
         "that the exact issuer identifier, including any path, belongs to a known operator"),
        ("discovery",
         "For a per-tenant issuer, the publisher verifies that it assigned the issuer "
         "identifier to the requested tenant"),
        ("authorization-endpoint",
         "Determine the publisher tenant from the requester's account or, if the account has "
         "access to several tenants, from the requester's selection. Verify that this tenant "
         "matches the requested `tenant` and, for a per-tenant issuer, that the issuer "
         "identifier is assigned to it."),
        ("metadata-retrieval",
         "If and only if the server responds with HTTP status code 404, the client MUST try "
         "the procedure in Section 4 of {{OIDC-DISCOVERY}} for the same issuer identifier. "
         "This applies to every service."),
        ("restoration",
         "Restoration MUST NOT reinstate invalidated grants or access tokens."),
        ("acs",
         "It MUST attribute the location to the requested application tenant using trusted "
         "operator information."),
        ("workload-verification",
         "that exact issuer identifier to `aud_tenant`, using trusted operator information."),
        ("rechecks",
         "When a provider commits, every check required at commit MUST succeed. This also "
         "applies when another setup commits or a connection changes at the same time. The "
         "approved changes MUST take effect together. If a check fails, the provider "
         "MUST stop setup. If a check or a change fails, it MUST NOT apply any of the "
         "proposed changes. This does not prevent disablement required by {{disable}}."),
        ("rechecks",
         "| The client has permission for the tenant and service ({{client}}). | None "
         "| At PAR and at commit |"),
        ("authorization-endpoint",
         "MUST NOT apply the proposed changes before the code is redeemed"),
        ("token-request",
         "MUST NOT issue a token or apply any of the proposed changes"),
        ("discovery",
         "The issuer's operator MUST control the endpoints and key sources published in "
         "its metadata."),
        ("par-error",
         "and no usable copy remains ({{key-refresh}}), the authorization server "
         "responds with HTTP status code 503 instead"),
        ("workload-validation",
         "If the grant is valid but lacks a permission, the errors in {{Section 7 of "
         "I-D.carleton-workload-authz-grant}} apply."),
        ("terminology",
         "The source is independent of the browser and of the messages exchanged "
         "during setup."),
        ("discovery",
         "The URL MUST have the same origin as the issuer identifier"),
        ("discovery",
         "The metadata of the verified issuer is sufficient evidence for them."),
        ("metadata-refresh",
         "A changed SAML value outside the peer's origin still requires independent "
         "verification."),
        ("tenant-substitution",
         "Each provider MUST verify operator assignments, including independent verification "
         "of values outside the peer's origin. There are two exceptions. The operator of a "
         "verified issuer controls the endpoints and key sources in its metadata "
         "({{discovery}}). For API access, control of the origin can replace verification of "
         "the client's operator ({{api-access-permission}})."),
        ("tenant-substitution",
         "a key in metadata that a tenant can edit, does not prove control"),
        ("client",
         "MUST reject the document if the redirect URIs or `jwks_uri` have another "
         "origin"),
        ("scim-response",
         "If `scim_base_uri` and `issuer` have different origins, the application "
         "MUST reject the response unless it verifies"),
        ("saml-validation",
         "An entity identifier that is not an HTTPS URL at the peer's origin "
         "requires an independently trusted federation record or a verified mapping."),
        ("commit-deadlines",
         "If the response to the initial token request is lost, 600 seconds are "
         "sufficient even if the publisher deferred the response"),
        ("commit-deadlines",
         "It measures that period from receipt of the authorization code or deferral "
         "code."),
        ("polling",
         "It commits only while processing a polling request"),
        ("deferral-request",
         "The server MUST NOT reject a poll ({{polling}}) because the client "
         "registration omits the grant type used for polling."),
        ("key-refresh",
         "apply separately to each metadata document and key set"),
        ("key-refresh",
         "If the attempt fails or returns an invalid key set, the provider can "
         "continue to use the earlier copy"),
        ("key-refresh",
         "the provider MUST stop using keys that the new copy omits or that came "
         "from an earlier `jwks_uri` value"),
        ("key-refresh",
         "If the provider rejects a retrieved metadata document, it MUST also stop "
         "using the earlier copy and its keys."),
        ("key-refresh",
         "SHOULD also attempt a retrieval when it cannot verify a signature. It MUST "
         "limit the frequency of repeated attempts."),
        ("key-refresh",
         "If an authorization server has no usable copy, it responds with HTTP "
         "status code 503. If it rejected the metadata document, it instead returns "
         "`invalid_client` for client authentication or `invalid_grant` for a connection "
         "assertion or workload grant."),
        ("details",
         "The only exception is a connection assertion, in which they are reversed"),
        ("workload-validation",
         "This section applies to registrations established by this service."),
        ("access-processing",
         "With client credentials, it is also bound to the authenticated client "
         "and has the requested `type`."),
        ("access-processing",
         "With a connection assertion, it is also bound to a client whose application "
         "origin is `iss` and whose keys verify the signature."),
        ("access-processing",
         "Exactly one matching connection authorizes the requested `resource` "
         "({{profile-resources}})."),
        ("access-processing",
         "The registration of that connection's client allows the grant that the request "
         "uses"),
        ("access-assertion",
         "An application that also issues grants to workloads MUST NOT issue one with that "
         "`sub` value to a workload."),
        ("profile-resources",
         "MUST NOT use the same resource identifier for more than one service type, even "
         "after it removes the connections that used it."),
        ("workload-claims",
         "The issuer MUST NOT sign a grant for a workload in which `sub` equals `iss`."),
        ("workload-validation",
         "It MUST reject a grant in which `sub` equals `iss`, unless it accepts the grant "
         "as a connection assertion under {{assertion-processing}}."),
        ("assertion-processing",
         "A valid proof for another key results in `invalid_grant`."),
        ("access-assertion",
         "The authorization server MUST NOT require client authentication."),
        ("access-processing",
         "It MUST then verify all of the following in this order, using the values in the "
         "request, and report the first failure"),
        ("access-assertion",
         "MUST accept the algorithm that the client used for client authentication during "
         "setup, unless the client's registration no longer permits it."),
        ("assertion-processing",
         "The server MUST NOT use any other key source, even if `iss` also "
         "identifies an authorization server or a workload identity provider."),
        ("assertion-processing",
         "No access token was issued for an earlier connection assertion with the same "
         "`iss`, `tenant`, `aud_tenant` and `jti` values."),
        ("assertion-processing",
         "verify all of the following in this order and report the first failure"),
        ("assertion-processing",
         "MUST record the `jti` value when it issues an access token and retain it until the "
         "assertion has expired, allowing for clock skew. If the same assertion arrives "
         "several times at once, at most one request can succeed. A failed request, including one "
         "that results in a nonce challenge, does not consume the value."),
        ("disable",
         "A provider MUST disable the connection if it learns from an "
         "independently verified source that different customers own the two "
         "tenants."),
        ("disable",
         "The publisher MUST also do so if it learns that the operator withdrew the "
         "client's permission"),
        ("disable",
         "expired evidence alone does not require disablement"),
        ("saml-validation",
         "For every setup, including a retry, each provider MUST "
         "retrieve the peer's metadata again."),
        ("saml-validation",
         "The publisher does so after it receives the pushed authorization request, "
         "and the application after it receives the configuration response."),
        ("saml-validation",
         "For the checks at commit ({{rechecks}}), each provider MUST "
         "use the latest validated metadata. If that metadata has expired or is more "
         "than 24 hours old, the provider MUST first retrieve and validate it again."),
        ("saml-validation",
         "Each provider MUST serve its metadata without a redirect"),
        ("ssrf",
         "MUST NOT follow redirects on back-channel requests except for SCIM"),
        ("saml-refresh",
         "A provider MUST NOT sign with a key that its current metadata omits."),
        ("scim-approval",
         "Before approval, the publisher MUST also tell its administrator whether "
         "the application will be able to read users and groups from other sources"),
        ("scim-operations",
         "Unless the publisher restricts reads, the application can read all users "
         "and groups of the tenant, including those from other sources."),
        ("workload-response",
         "unless it verifies, using trusted operator information and before "
         "retrieving workload metadata, that the same operator runs both issuers"),
        ("workload-claims",
         "Once the publisher has committed a registration that relies on an issuer, "
         "a `tenant` claim in any grant that the issuer signs for that authorization "
         "server MUST identify the tenant"),
        ("workload-claims",
         "The issuer MUST NOT let a workload or tenant choose the value. Both "
         "requirements continue after the publisher disables or removes the "
         "registration"),
        ("workload-validation",
         "and still current ({{key-refresh}})"),
        ("workload-validation",
         "If a grant fails any of these rules, the server MUST return the "
         "`invalid_grant` error code, even if the failure concerns the requested "
         "resource. If a server failure prevents a check, it responds with an HTTP "
         "5xx status code instead."),
    )

    def test_rules(self):
        for anchor, rule in self.RULES:
            with self.subTest(anchor=anchor, rule=rule):
                self.assertIn(rule, " ".join(section(anchor).split()))


class WithdrawnKeys(unittest.TestCase):
    """Client and workload keys. Times are in hours since the first retrieval."""

    @classmethod
    def setUpClass(cls):
        cls.text = " ".join(section("key-refresh").split())
        cls.refresh = int(re.search(r"If a copy is more than (\d+) hours old, the "
                                    r"provider MUST attempt", cls.text).group(1))
        cls.limit = 24 * int(re.search(r"MUST NOT use it once it is more than (\d+) "
                                       r"days old", cls.text).group(1))

    def verify(self, state, key, now, fetch):
        """Return the result for a signature and the copies the provider then holds."""
        state = {name: dict(copy) for name, copy in state.items()}
        for name in ("document", "keys"):
            if now - state[name]["retrieved"] > self.refresh:
                new = fetch(name, state["document"]["value"])
                if new == "unacceptable":
                    if name == "document":
                        return "invalid", {}
                    new = None
                if new is not None:
                    if name == "document" and new != state[name]["value"]:
                        state["keys"] = {"value": set(), "retrieved": -self.limit - 1}
                    state[name] = {"value": new, "retrieved": now}
        if any(now - copy["retrieved"] > self.limit for copy in state.values()):
            return 503, state
        return ("accepted" if key in state["keys"]["value"] else "rejected"), state

    def test_withdrawn_key_stops_working(self):
        first = {"document": {"value": "jwks/1", "retrieved": 0},
                 "keys": {"value": {"k1"}, "retrieved": 0}}
        def replaced(name, uri):
            return "jwks/1" if name == "document" else {"k2"}
        def moved(name, uri):
            return "jwks/2" if name == "document" else {"jwks/2": {"k2"}}.get(uri)
        def moved_unavailable(name, uri):
            return "jwks/2" if name == "document" else None
        def unavailable(name, uri):
            return None
        self.assertEqual(self.verify(first, "k1", 24, replaced)[0], "accepted")
        self.assertEqual(self.verify(first, "k1", 25, replaced)[0], "rejected")
        self.assertEqual(self.verify(first, "k2", 25, replaced)[0], "accepted")
        self.assertEqual(self.verify(first, "k1", 25, moved)[0], "rejected")
        self.assertEqual(self.verify(first, "k1", 25, moved_unavailable)[0], 503)
        # An unacceptable document ends the use of the earlier copy at once. An
        # unusable key set counts as a failed attempt.
        def bad_document(name, uri):
            return "unacceptable" if name == "document" else {"k1"}
        def bad_keys(name, uri):
            return "jwks/1" if name == "document" else "unacceptable"
        self.assertEqual(self.verify(first, "k1", 25, bad_document)[0], "invalid")
        self.assertEqual(self.verify(first, "k1", 25, bad_keys)[0], "accepted")
        self.assertEqual(self.verify(first, "k1", 169, bad_keys)[0], 503)

        # Blocking retrieval extends the use of the key to 7 days and no further.
        state = first
        for now in range(25, 169, 24):
            result, state = self.verify(state, "k1", now, unavailable)
            self.assertEqual(result, "accepted")
        self.assertEqual(self.verify(state, "k1", 168, unavailable)[0], "accepted")
        self.assertEqual(self.verify(state, "k1", 169, unavailable)[0], 503)
        self.assertEqual(self.verify(state, "k2", 169, replaced)[0], "accepted")

        # A current key set does not make up for an outdated document.
        def keys_only(name, uri):
            return None if name == "document" else {"k1"}
        self.assertEqual(self.verify(first, "k1", 169, keys_only)[0], 503)


class IdenticalRetry(unittest.TestCase):
    """A retry matches on verified identifiers and endpoints, not only the request."""

    def setUp(self):
        (detail,), _ = examples(SAML)
        self.record = {"details": detail, "client": CLIENT,
                       "entity_id": detail["sp_entity_id"],
                       "acs_location": "https://payroll.example/acs/old", "keys": ("k1",),
                       "issuer": "https://login.example",
                       "jwks_uri": "https://login.example/jwks",
                       "token_endpoint": "https://login.example/token",
                       "sso_location": "https://login.example/saml/sso"}

    # What a metadata refresh can change once a connection is established.
    REFRESHABLE = {"keys", "jwks_uri", "token_endpoint", "sso_location"}

    @classmethod
    def identical(cls, record, retry, *, verified_outside_origin=()):
        # A changed endpoint matches only if a metadata refresh could make the change.
        moved = {k: retry[k] for k in cls.REFRESHABLE | {"issuer"} if k in retry}
        try:
            current = cls.refresh(record, moved,
                                  verified_outside_origin=verified_outside_origin)
        except ValueError:
            return False
        return current == retry

    @staticmethod
    def may_continue(approved, current):
        return all(approved[k] == current[k] for k in approved if k != "keys")

    @classmethod
    def refresh(cls, record, metadata, *, verified_outside_origin=()):
        if metadata["issuer"] != record["issuer"]:
            raise ValueError("issuer")
        changes = dict(metadata)
        # The list in the document can change without changing the registration.
        changes.pop("acs", None)
        # Metadata of the verified issuer is sufficient for its own endpoints.
        # A SAML location outside the origin needs independent verification.
        url = metadata.get("sso_location", record.get("sso_location"))
        if (url != record.get("sso_location") and url not in verified_outside_origin
                and urlsplit(url)[:2] != urlsplit(record["issuer"])[:2]):
            # This model lists only one location. The old one was removed.
            changes["sso_location"] = None
        if not set(changes) <= cls.REFRESHABLE | {"issuer"}:
            raise ValueError("fixed value")
        return dict(record, **changes)

    def test_key_rotation_during_acs_transition(self):
        old = self.record["acs_location"]
        new = "https://payroll.example/acs/new"
        record = self.record
        for listed, usable, key in [((old, new), {old}, "k2"),
                                    ((new,), set(), "k3"),
                                    ((old, new), {old}, "k4")]:
            with self.subTest(listed=listed, key=key):
                metadata = dict(issuer=record["issuer"], acs=listed, keys=(key,))
                record = self.refresh(record, metadata)
                self.assertEqual(record["keys"], (key,))
                self.assertEqual(record["acs_location"], old)
                self.assertEqual(set(listed).intersection({record["acs_location"]}), usable)
        # A retry cannot move the registered location.
        self.assertFalse(self.identical(record, dict(record, acs_location=new)))

    def test_unverified_sso_move_does_not_block_key_rotation(self):
        metadata = dict(issuer=self.record["issuer"], keys=("k2",),
                        sso_location="https://sso.example/saml")
        refreshed = self.refresh(self.record, metadata)
        self.assertIsNone(refreshed["sso_location"])
        self.assertEqual(refreshed["keys"], ("k2",))
        verified = self.refresh(refreshed, metadata,
                                verified_outside_origin=(metadata["sso_location"],))
        self.assertEqual(verified["sso_location"], metadata["sso_location"])

    def test_identity_provider_moves_its_sso_location(self):
        moved = dict(self.record, sso_location="https://login.example/saml/v2/sso")
        self.assertTrue(self.identical(self.record, moved))
        outside = dict(self.record, sso_location="https://sso.example/saml")
        self.assertFalse(self.identical(self.record, outside))
        self.assertTrue(self.identical(
            self.record, outside, verified_outside_origin=(outside["sso_location"],)))
        # The entity identifier and ACS location stay fixed.
        self.assertFalse(self.identical(self.record, dict(moved, entity_id="other")))
        self.assertFalse(self.identical(self.record, dict(moved, acs_location="other")))

    def test_refresh_moves_permitted_endpoints_only(self):
        issuer = self.record["issuer"]
        moved = self.refresh(self.record, {"issuer": issuer,
                                           "jwks_uri": issuer + "/keys/2",
                                           "token_endpoint": issuer + "/v2/token"})
        self.assertEqual(moved["jwks_uri"], issuer + "/keys/2")
        self.assertTrue(self.identical(self.record, moved))
        outside = "https://keys.example/jwks"
        for bad in ({"issuer": "https://other.example"},
                    {"issuer": "https://other.example", "jwks_uri": outside},
                    {"issuer": issuer, "entity_id": "other"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.refresh(self.record, bad)
        # The verified issuer can name endpoints and keys at any origin.
        for name in ("jwks_uri", "token_endpoint"):
            with self.subTest(outside=name):
                moved = self.refresh(self.record, {"issuer": issuer, name: outside})
                self.assertEqual(moved[name], outside)
                self.assertTrue(self.identical(self.record,
                                               dict(self.record, **{name: outside})))

    @staticmethod
    def committed(detail, registration):
        # What the publisher records; the registered redirect URIs are not included.
        return {"details": detail, "client": registration["client_id"],
                "issuer": "https://login.example", "keys": ("k1",),
                "jwks_uri": "https://login.example/jwks",
                "token_endpoint": "https://login.example/token"}

    @staticmethod
    def may_redeem(pushed_redirect_uri, redirect_uri):
        return redirect_uri == pushed_redirect_uri

    def test_recovery_after_the_registered_callback_changed(self):
        (detail,), _ = oidc_examples()
        before = fixture("client-registration.json")
        old, new = before["redirect_uris"][0], "https://payroll.example/v2/callback"
        # The publisher commits, the token response is lost, and the callback moves.
        record = self.committed(detail, before)
        after = dict(before, redirect_uris=[new])
        self.assertTrue(self.identical(record, self.committed(dict(detail), after)))
        # Each transaction keeps the redirect URI that it pushed.
        self.assertTrue(self.may_redeem(new, new))
        self.assertFalse(self.may_redeem(old, new))

    def test_changed_acs_behind_unchanged_metadata_url(self):
        retry = dict(self.record, acs_location="https://payroll.example/acs/new")
        self.assertEqual(retry["details"], self.record["details"])
        self.assertFalse(self.identical(self.record, retry))

    def test_change_between_approval_and_commit(self):
        # Within one transaction, only verified keys can change.
        approved = dict(self.record)
        for change in ({"entity_id": "https://payroll.example/sp/other"},
                       {"acs_location": "https://payroll.example/acs/new"},
                       {"jwks_uri": "https://login.example/keys/2"},
                       {"token_endpoint": "https://login.example/v2/token"},
                       {"sso_location": "https://login.example/saml/v2/sso"}):
            with self.subTest(change=change):
                self.assertFalse(self.may_continue(approved, dict(approved, **change)))
        self.assertTrue(self.may_continue(approved, dict(approved, keys=("k2",))))

    def test_verified_key_rotation_keeps_retry_identical(self):
        self.assertTrue(self.identical(self.record, dict(self.record)))
        self.assertTrue(self.identical(self.record, dict(self.record, keys=("k2",))))


class MetadataRoles(unittest.TestCase):
    """Refreshed metadata is checked for the server's role, not for setup."""

    PRESENT = {
        "publisher": {"authorization_endpoint", "token_endpoint",
                      "pushed_authorization_request_endpoint",
                      "tenant_configuration_endpoint"},
        "OpenID Provider": {"authorization_endpoint", "token_endpoint", "jwks_uri"},
        "workload issuer": {"jwks_uri"},
    }

    @classmethod
    def valid(cls, role, issuer, metadata):
        # No role has to support access after setup.
        return metadata.get("issuer") == issuer and cls.PRESENT[role] <= set(metadata)

    @staticmethod
    def can_give_access(metadata):
        # A capability. It does not authorize access under any connection.
        return "client_credentials" in metadata.get("grant_types_supported", ())

    def test_each_role_has_its_own_requirements(self):
        publisher = fixture("authorization-server-metadata.json")
        issuer = publisher["issuer"]
        self.assertTrue(self.valid("publisher", issuer, publisher))
        without_keys = {k: v for k, v in publisher.items() if k != "jwks_uri"}
        self.assertTrue(self.valid("publisher", issuer, without_keys))
        provider = {k: publisher[k] for k in ("issuer", *self.PRESENT["OpenID Provider"])}
        self.assertTrue(self.valid("OpenID Provider", issuer, provider))
        self.assertTrue(self.valid("workload issuer", issuer,
                                   {"issuer": issuer, "jwks_uri": issuer + "/jwks"}))
        for role in self.PRESENT:
            self.assertFalse(self.valid(role, "https://other.example", publisher))

    def test_access_needs_the_grant_in_metadata(self):
        publisher = fixture("authorization-server-metadata.json")
        self.assertTrue(self.can_give_access(publisher))
        for without in (dict(publisher, grant_types_supported=["authorization_code"]),
                        {k: v for k, v in publisher.items() if k != "grant_types_supported"}):
            self.assertFalse(self.can_give_access(without))
            self.assertTrue(self.valid("publisher", publisher["issuer"], without))


class ClientIdMetadata(unittest.TestCase):
    """Decide whether the publisher accepts a client that it did not register."""

    @staticmethod
    def accept(client_id, tenant, *, document, operators, permissions):
        """Permissions name one tenant, or "*" for all that the operator assigns."""
        origin = "{0.scheme}://{0.netloc}".format(urlsplit(client_id))
        if origin not in operators:  # Checked before the document is retrieved.
            return False
        fetched = document()
        # Keys are inline or at a URL, but not both (Section 4.1 of CIMD).
        if ("jwks" in fetched) == ("jwks_uri" in fetched):
            return False
        # The server can also read the older member with a single method.
        methods = fetched.get("token_endpoint_auth_methods_supported",
                              [fetched.get("token_endpoint_auth_method", "none")])
        uris = [*fetched.get("redirect_uris", ()), *filter(None, [fetched.get("jwks_uri")])]
        return (fetched.get("client_id") == client_id
                and bool(fetched.get("redirect_uris"))
                and all(uri.startswith(origin + "/") for uri in uris)
                and "private_key_jwt" in methods
                and bool({tenant, "*"} & permissions.get(client_id, set())))

    def setUp(self):
        self.document = fixture("client-registration.json")
        self.state = dict(document=lambda: self.document,
                          operators={"https://payroll.example": "Payroll"},
                          permissions={CLIENT: {"*"}})

    def test_one_permission_covers_every_customer(self):
        for tenant in ("P42", "P99", "added-later"):
            with self.subTest(tenant=tenant):
                self.assertTrue(self.accept(CLIENT, tenant, **self.state))
        self.state["permissions"] = {CLIENT: {"P42"}}
        self.assertTrue(self.accept(CLIENT, "P42", **self.state))
        self.assertFalse(self.accept(CLIENT, "P99", **self.state))

    @classmethod
    def accept_for_api_access(cls, client_id, *, document, blocked=(), shared=()):
        """The origin is enough unless the publisher blocks it or knows it is shared."""
        origin = "{0.scheme}://{0.netloc}".format(urlsplit(client_id))
        if origin in blocked or client_id in blocked or origin in shared:
            return False
        return cls.accept(client_id, "any", document=document, operators={origin},
                          permissions={client_id: {"*"}})

    def test_api_access_needs_no_permission_in_advance(self):
        state = dict(document=lambda: self.document)
        self.assertTrue(self.accept_for_api_access(CLIENT, **state))
        origin = "https://payroll.example"
        for change in (dict(blocked={origin}), dict(blocked={CLIENT}), dict(shared={origin})):
            with self.subTest(change=change):
                self.assertFalse(self.accept_for_api_access(CLIENT, **state, **change))
        # Every other requirement for the document still applies.
        self.document = dict(self.document, jwks_uri="https://keys.example/jwks")
        self.assertFalse(self.accept_for_api_access(CLIENT, **state))
        # The exception does not reach the other services.
        self.document = fixture("client-registration.json")
        self.assertFalse(self.accept(CLIENT, "P42", document=lambda: self.document,
                                     operators=set(), permissions={}))
        text = " ".join(section("api-access-permission").split())
        self.assertIn("unless the operator has limited or withdrawn that permission", text)
        self.assertIn("For this service only, a client that the authorization server "
                      "authenticates using its Client ID Metadata Document", text)
        self.assertIn("MUST be able to block a client identifier or an origin. When it "
                      "blocks either, it MUST disable the connections of every affected "
                      "client for this service", text)
        self.assertIn("MUST NOT rely on this section for an origin where it knows that "
                      "parties other than the operator can publish documents", text)

    def test_document_alone_grants_nothing(self):
        self.state["permissions"] = {}
        self.assertFalse(self.accept(CLIENT, "P42", **self.state))

    def test_permission_is_for_the_exact_client_identifier(self):
        other = CLIENT + "/other"
        self.document = dict(self.document, client_id=other)
        self.assertFalse(self.accept(other, "P42", **self.state))

    def test_unknown_origin_is_never_retrieved(self):
        self.state["document"] = lambda: self.fail("The document was retrieved.")
        self.assertFalse(self.accept("https://evil.example/client", "P42", **self.state))

    def test_unacceptable_documents(self):
        for change in ({"client_id": "https://payroll.example/other"},
                       {"jwks_uri": "https://keys.example/jwks"},
                       {"redirect_uris": ["https://evil.example/callback"]},
                       {"token_endpoint_auth_methods_supported": ["none"]}):
            with self.subTest(change=change):
                self.document = dict(fixture("client-registration.json"), **change)
                self.assertFalse(self.accept(CLIENT, "P42", **self.state))

    def without(self, *names, **added):
        self.document = {k: v for k, v in fixture("client-registration.json").items()
                         if k not in names} | added
        return self.accept(CLIENT, "P42", **self.state)

    def test_other_forms_of_keys_and_methods(self):
        plural, single = ("token_endpoint_auth_methods_supported",
                          "token_endpoint_auth_method")
        self.assertTrue(self.without("jwks_uri", jwks={"keys": []}))
        self.assertTrue(self.without(plural, **{single: "private_key_jwt"}))
        self.assertFalse(self.without(plural, **{single: "none"}))
        self.assertFalse(self.without(jwks={"keys": []}))  # Both forms of keys.

    def test_incomplete_documents_are_rejected(self):
        for name in ("client_id", "redirect_uris", "jwks_uri",
                     "token_endpoint_auth_methods_supported"):
            with self.subTest(missing=name):
                self.assertFalse(self.without(name))


class IssuerAssignment(unittest.TestCase):
    """An issuer is per-tenant unless trusted information shows otherwise."""

    ISSUER = "https://login.example"

    @staticmethod
    def accepted(issuer, tenant, *, shared=(), assigned=None):
        return issuer in shared or (assigned or {}).get(issuer) == tenant

    def test_unknown_tenancy_needs_an_assignment(self):
        definition = " ".join(section("terminology").split())
        self.assertIn("An issuer is treated as a per-tenant issuer unless trusted "
                      "operator information shows that it serves several tenants.", definition)
        self.assertFalse(self.accepted(self.ISSUER, "A17"))
        self.assertTrue(self.accepted(self.ISSUER, "A17", assigned={self.ISSUER: "A17"}))

    def test_shared_issuer_and_issuer_of_another_tenant(self):
        self.assertTrue(self.accepted(self.ISSUER, "A17", shared={self.ISSUER}))
        self.assertFalse(self.accepted(self.ISSUER, "A17", assigned={self.ISSUER: "A18"}))


class SignatureAlgorithms(unittest.TestCase):
    PARAMETERS = ("token_endpoint_auth_signing_alg_values_supported",
                  "dpop_signing_alg_values_supported")

    def usable(self, metadata, client, dpop):
        """The client stops before PAR if either signature has no common algorithm."""
        return all(set(metadata[name]) & supported
                   for name, supported in zip(self.PARAMETERS, (client, dpop)))

    def test_mandatory_and_alternative_algorithms(self):
        metadata = fixture("authorization-server-metadata.json")
        self.assertTrue(self.usable(metadata, {"RS256"}, {"ES256"}))
        for name in self.PARAMETERS:
            # A deployment can enable another algorithm instead of the mandatory one.
            only = dict(metadata, **{name: ["PS256"]})
            with self.subTest(name=name):
                self.assertFalse(self.usable(only, {"RS256"}, {"ES256"}))
                self.assertTrue(self.usable(only, {"RS256", "PS256"}, {"ES256", "PS256"}))


class SamlKeyRotation(unittest.TestCase):
    """Times are in hours. A refresh is due after 24 hours but can fail."""

    @classmethod
    def setUpClass(cls):
        text = " ".join(section("saml-refresh").split())
        def hours(pattern):
            return int(re.search(pattern, text).group(1))
        cls.refresh = hours(r"at least every (\d+) hours")
        cls.max_age = hours(r"retrieved more than (\d+) hours earlier")
        cls.publish = hours(r"at least (\d+) hours before using it")
        cls.retain = hours(r"decrypt with an encryption key for at least (\d+) hours")

    @staticmethod
    def must_refresh(role, *, uses_peer_keys):
        return role == "identity provider" or uses_peer_keys

    def test_identity_provider_refreshes_without_using_peer_keys(self):
        # It needs current metadata for the ACS location.
        self.assertIn("the identity provider and any service provider relying on peer keys "
                      "MUST attempt to retrieve metadata from the approved URL",
                      " ".join(section("saml-refresh").split()))
        self.assertTrue(self.must_refresh("identity provider", uses_peer_keys=False))
        self.assertTrue(self.must_refresh("service provider", uses_peer_keys=True))
        self.assertFalse(self.must_refresh("service provider", uses_peer_keys=False))

    def test_removed_encryption_key_is_not_used_after_it_is_retired(self):
        # The last retrieval was just before the removal at 0. Every refresh fails.
        last_use = self.max_age
        self.assertLess(last_use, self.retain)

    def test_one_failed_refresh_does_not_interrupt_signing_key_rotation(self):
        # The metadata was retrieved just before the new key was added at 0.
        second_attempt = 2 * self.refresh
        self.assertLessEqual(second_attempt, self.publish)

    def test_invalid_refresh_cannot_replace_keys_or_extend_lifetime(self):
        _, config = examples(SAML)
        entity = config["idp_entity_id"]
        cached = dict(entity=entity, key="old", retrieved=0, expires=60)
        fresh = dict(entity=entity, key="new", retrieved=self.refresh, expires=120)

        def usable_key(result, now, *, encrypt=False):
            # Model a retrieval failure or a document for the wrong entity.
            current = result if result and result["entity"] == entity else cached
            if now >= current["expires"]:
                return None
            if encrypt and now - current["retrieved"] > self.max_age:
                return None
            return current["key"]

        for result in (None, dict(fresh, entity="https://login.example/saml/Contractors")):
            with self.subTest(result=result):
                self.assertEqual(usable_key(result, 49), "old")
                self.assertIsNone(usable_key(result, 49, encrypt=True))
                self.assertIsNone(usable_key(result, 60))
        self.assertEqual(usable_key(fresh, 60, encrypt=True), "new")

    def test_metadata_expires_within_seven_days(self):
        text = " ".join(section("saml-refresh").split())
        for rule in (
                "earliest applicable entity or role `validUntil` (E76 of {{SAML2-ERRATA}}) or 7 days after "
                "retrieval, whichever comes first",
                "Neither a retrieval failure nor a validation failure changes the "
                "retrieval time or expiration of the last validated copy.",
                "Without valid metadata, providers MUST stop operations that depend on it.",
                "sooner if `cacheDuration` or expiration requires it",
                "`cacheDuration` governs refresh only (E94 of {{SAML2-ERRATA}})."):
            with self.subTest(rule=rule):
                self.assertIn(rule, text)
        limit = 24 * int(re.search(r"or (\d+) days after retrieval", text).group(1))

        def expires(metadata):
            # Each list holds the values on the root, entity, and role, if present.
            return min([metadata["retrieved"] + limit, *metadata.get("valid_until", [])])

        def refresh_due(metadata):
            retrieved = metadata["retrieved"]
            return min([retrieved + self.refresh, expires(metadata),
                        *(retrieved + d for d in metadata.get("cache_duration", []))])

        def after_refresh(current, result):
            return result if result and result["valid"] else current

        def operates(metadata, now):
            return now < expires(metadata)

        for valid_until, expected in (([], 168), ([48], 48), ([720], 168), ([87600], 168),
                                      ([720, 60], 60), ([60, 720], 60), ([720, 240, 12], 12)):
            with self.subTest(valid_until=valid_until):
                self.assertEqual(expires(dict(retrieved=0, valid_until=valid_until)), expected)

        # Failed refreshes extend neither deadline. Use stops at exactly 168 hours.
        for valid_until, last in (([], 168), ([87600], 168), ([100], 100)):
            metadata = dict(retrieved=0, valid=True, valid_until=valid_until)
            for now in range(self.refresh, last, self.refresh):
                for result in (None, dict(retrieved=now, valid=False)):
                    metadata = after_refresh(metadata, result)
            with self.subTest(valid_until=valid_until):
                self.assertTrue(operates(metadata, last - 1))
                self.assertFalse(operates(metadata, last))
                # A successful refresh restores operation.
                renewed = after_refresh(metadata, dict(retrieved=last, valid=True))
                self.assertTrue(operates(renewed, last))

        # A short cache duration brings the refresh forward, not the expiration.
        cached = dict(retrieved=0, cache_duration=[72, 6])
        self.assertEqual((refresh_due(cached), expires(cached)), (6, 168))
        self.assertEqual(refresh_due(dict(retrieved=0, cache_duration=[72])), self.refresh)
        self.assertEqual(refresh_due(dict(retrieved=0, valid_until=[12])), 12)
        # The limit leaves room for daily refreshes and for key rotation.
        self.assertGreater(limit, max(self.publish, self.max_age))


class UserProvisioning(unittest.TestCase):
    """The identity provider is the application and calls the publisher's SCIM service."""

    def setUp(self):
        (self.detail,), self.result = examples(SCIM)
        self.base = self.result["scim_base_uri"]
        self.issuer = self.result["issuer"]
        self.operated = {self.base}  # From trusted operator information.
        self.config = self.issuer + "/tenant-configuration"
        self.connection = dict(tenant="AcmeProd", state="active")
        other = dict(tenant="AcmeProd", state="active")  # Another source of accounts.
        self.users = {("AcmeProd", "u1"): dict(source=self.connection),
                      ("AcmeProd", "root"): dict(source=self.connection, privileged=True),
                      ("AcmeProd", "u2"): dict(source=other),
                      ("AcmeSandbox", "u9"): dict(source=other)}
        self.groups = {"staff": self.connection, "admins": self.connection,
                       "local": other}
        self.privileged_groups = {"admins"}
        self.members = {"admins": {"operators"}}  # operators is nested in admins.
        self.permitted = set()  # Explicit decisions by an administrator,
        self.permitted_for = self.connection  # which apply to one connection.

    def allows(self, connection, change):
        return connection is self.permitted_for and change in self.permitted

    def accept(self, base):
        url, issuer = urlsplit(base), urlsplit(self.issuer)
        if url.scheme != "https" or url.username or set("?#") & set(base):
            return False
        if base == self.config:
            return False
        return (url.scheme, url.netloc) == (issuer.scheme, issuer.netloc) or base in self.operated

    def token(self, resource):
        # The connection decides which resource a request can name.
        if self.connection["state"] != "active":
            return "invalid_grant"
        if resource != self.base:
            return "invalid_grant"
        return dict(resource=resource, connection=self.connection, jkt="key")

    def update(self, token, tenant, user, change, *, scheme="DPoP", proof="key"):
        """Return the HTTP status code of a SCIM request."""
        if (scheme != "DPoP" or proof != token["jkt"] or token["resource"] != self.base
                or token["connection"]["state"] != "active"):
            return 401
        return self.operate(token["connection"], tenant, "Users", user, change)

    def privileged_group(self, name, members):
        # Direct and indirect members of a privileged group are privileged too.
        return (name in self.privileged_groups
                or any(name in nested and self.privileged_group(parent, members)
                       for parent, nested in members.items()))

    def privileged_account(self, name, account):
        return bool(account.get("privileged") or "admin" in account.get("roles", ())
                    or self.privileged_group(name, self.members))

    def operate(self, connection, tenant, kind, name, change):
        # The connection determines the tenant, whatever the request names.
        if tenant != connection["tenant"]:
            return 404
        if kind == "Groups":
            grants = change.get("privileged") or self.privileged_group(name, self.members)
            if grants and not self.allows(connection, "privileged"):
                return 403
            if (self.groups.setdefault(name, connection) is not connection
                    and not self.allows(connection, "other accounts")):
                return 403
            self.members.setdefault(name, set()).update(change.get("members", ()))
            return 200
        if kind != "Users":
            return 403
        account = self.users.get((tenant, name))
        if account is None:
            return 404
        states = account, {**account, **change}  # Before and after the change.
        if (any(self.privileged_account(name, state) for state in states)
                and not self.allows(connection, "privileged")):
            return 403
        if (account["source"] is not connection
                and not self.allows(connection, "other accounts")):
            return 403
        account.update(change)
        return 200

    def bulk(self, connection, operations):
        return [self.operate(connection, *operation) for operation in operations]

    def test_changes_that_need_explicit_permission(self):
        change = {"active": False}
        operations = [("AcmeProd", "Users", "u1", change),
                      ("AcmeProd", "Users", "root", change),
                      ("AcmeProd", "Users", "u2", change),
                      ("AcmeProd", "Groups", "staff", change),
                      ("AcmeProd", "Groups", "admins", change),
                      ("AcmeProd", "Devices", "d1", change),
                      ("AcmeSandbox", "Users", "u9", change)]
        for permitted, expected in (
                (set(), [200, 403, 403, 200, 403, 403, 404]),
                ({"privileged"}, [200, 200, 403, 200, 200, 403, 404]),
                ({"other accounts"}, [200, 403, 200, 200, 403, 403, 404])):
            with self.subTest(permitted=permitted):
                self.permitted = permitted
                # Each operation has the same result alone and in a bulk request.
                self.assertEqual(self.bulk(self.connection, operations), expected)
                self.assertEqual([self.operate(self.connection, *operation)
                                  for operation in operations], expected)

    def test_new_setup_owns_earlier_accounts_only_by_explicit_decision(self):
        operations = [("AcmeProd", "Users", "u1", {"active": False}),
                      ("AcmeProd", "Groups", "staff", {"members": {"u1"}}),
                      ("AcmeProd", "Groups", "local", {"members": {"u1"}}),
                      ("AcmeProd", "Users", "root", {"active": False})]
        self.assertEqual(self.bulk(self.connection, operations), [200, 200, 403, 403])
        earlier, new = self.connection, dict(self.connection)
        self.assertEqual(self.bulk(new, operations), [403] * 4)
        for account in self.users.values():
            if account["source"] is earlier:
                account["source"] = new
        self.groups = {k: new if v is earlier else v for k, v in self.groups.items()}
        # Neither privileged accounts nor other sources are included.
        self.assertEqual(self.bulk(new, operations), [200, 200, 403, 403])
        self.assertEqual(self.bulk(earlier, operations), [403] * 4)

    def test_ownership_follows_the_publishers_own_record(self):
        def set_up_again(record):
            # The publisher reuses its active record. It cannot see the application's.
            return record if record and record["state"] == "active" else dict(
                tenant="AcmeProd", state="active")
        change = ("AcmeProd", "Users", "u1", {"active": False})
        again = set_up_again(self.connection)  # Only the application removed its record.
        self.assertEqual(self.operate(again, *change), 200)
        self.assertEqual(self.operate(set_up_again(None), *change), 403)

    def test_identical_restoration_keeps_sources_but_invalidates_old_token(self):
        token = self.token(self.base)
        earlier = self.connection
        self.permitted = {"privileged", "other accounts"}
        self.assertEqual(self.update(token, "AcmeProd", "root", {"active": True}), 200)
        earlier["state"] = "disabled"
        self.assertEqual(self.token(self.base), "invalid_grant")
        self.connection = dict(earlier, state="active")
        for user in self.users.values():
            if user["source"] is earlier:
                user["source"] = self.connection
        self.groups = {k: self.connection if v is earlier else v for k, v in self.groups.items()}
        change = ("AcmeProd", "u1", {"active": False})
        self.assertEqual(self.update(token, *change), 401)
        self.assertEqual(self.update(self.token(self.base), *change), 200)
        operations = [("AcmeProd", "Groups", name, {"members": {"u1"}})
                      for name in ("staff", "local", "admins")]
        # The restored connection keeps its accounts but not the separate permissions.
        self.assertEqual(self.bulk(self.connection, operations), [200, 403, 403])

    def test_becoming_privileged_needs_permission(self):
        operations = [
            ("AcmeProd", "Users", "u1", {"roles": ["admin"]}),
            ("AcmeProd", "Users", "u1", {"privileged": True}),
            ("AcmeProd", "Users", "u1", {"roles": ["staff"]}),
            ("AcmeProd", "Groups", "staff", {"privileged": True}),
            ("AcmeProd", "Groups", "staff", {"members": {"u1"}}),
            # The change is to an ordinary group that is nested in a privileged one.
            ("AcmeProd", "Groups", "operators", {"members": {"u1"}}),
        ]
        self.assertEqual(self.bulk(self.connection, operations), [403, 403, 200, 403, 200, 403])
        self.assertEqual(self.users["AcmeProd", "u1"]["roles"], ["staff"])
        self.assertNotIn("operators", self.members)
        self.permitted = {"privileged"}
        self.assertEqual(self.bulk(self.connection, operations), [200] * 6)
        # Each source of privilege protects the account, also from losing it.
        self.permitted = set()
        for state, members in (({"privileged": True}, {}), ({"roles": ["admin"]}, {}),
                               ({}, {"admins": {"operators"}, "operators": {"u1"}})):
            with self.subTest(state=state):
                self.users["AcmeProd", "u1"] = dict(source=self.connection, **state)
                self.members = members
                lose = {"privileged": False, "roles": []}
                self.assertEqual(
                    self.operate(self.connection, "AcmeProd", "Users", "u1", lose), 403)

    @staticmethod
    def bind(bindings, accounts, connection, assignment):
        """Bind unbound accounts of the assigned connection by their externalId."""
        values = [a["externalId"] for a in accounts.values() if a["source"] is connection]
        for name, account in accounts.items():
            if (account["source"] is connection and assignment["connection"] is connection
                    and name not in bindings and values.count(account["externalId"]) == 1
                    and (assignment["sso"], account["externalId"]) not in bindings.values()):
                bindings[name] = (assignment["sso"], account["externalId"])

    def test_attribute_change_never_moves_a_binding(self):
        accounts = {"u1": dict(source=self.connection, externalId="s1"),
                    "u2": dict(source=self.connection, externalId="s2"),
                    "u3": dict(source=self.connection, externalId="s2"),
                    "u4": dict(source=None, externalId="s1")}
        assignment, bindings = dict(connection=self.connection, sso="AcmeStaff-AcmeProd"), {}
        self.bind(bindings, accounts, self.connection, assignment)
        # The duplicate value and the account from another source bind nothing.
        self.assertEqual(bindings, {"u1": ("AcmeStaff-AcmeProd", "s1")})
        accounts["u1"]["externalId"] = "s9"
        self.bind(bindings, accounts, self.connection, assignment)
        self.assertEqual(bindings, {"u1": ("AcmeStaff-AcmeProd", "s1")})
        # The old value is unique again, but its subject is still bound to u1.
        accounts["u5"] = dict(source=self.connection, externalId="s1")
        self.bind(bindings, accounts, self.connection, assignment)
        self.assertNotIn("u5", bindings)
        # The way in which the subject was bound does not matter.
        proven = {"u4": ("AcmeStaff-AcmeProd", "s1")}
        self.bind(proven, accounts, self.connection, assignment)
        self.assertNotIn("u5", proven)
        # Another SSO configuration has its own subjects.
        self.bind(bindings, accounts, self.connection,
                  dict(assignment, sso="Contractors-AcmeProd"))
        self.assertEqual(bindings["u5"], ("Contractors-AcmeProd", "s1"))
        other = dict(self.connection)
        self.bind(fresh := {}, accounts, self.connection, dict(assignment, connection=other))
        self.assertEqual(fresh, {})

    def test_base_uri(self):
        self.assertTrue(self.accept(self.base))
        self.assertTrue(self.accept(self.issuer + "/scim/v2"))
        for base in ("https://other.example/scim", "http://payroll.example/scim/v2/AcmeProd",
                     self.issuer + "/scim?tenant=AcmeProd", self.issuer + "/scim#x", self.config,
                     self.issuer.replace("//", "//user@") + "/scim"):
            with self.subTest(base=base):
                self.operated = {self.base, base} if "@" in base else {self.base}
                self.assertFalse(self.accept(base))

    def test_token_for_one_resource(self):
        self.assertEqual(self.token("https://payroll.example/scim/v2/AcmeSandbox"), "invalid_grant")
        args = ("AcmeProd", "u1", {"active": False})
        self.assertEqual(self.update(self.token(self.base), *args), 200)
        for resource in (self.config, self.detail["type"]):
            self.assertEqual(self.token(resource), "invalid_grant")
        # The token issued during setup is valid only at the configuration endpoint.
        setup = dict(resource=self.config, connection=self.connection, jkt="key")
        self.assertEqual(self.update(setup, *args), 401)

    def test_requests_need_proof_and_stay_in_the_tenant(self):
        token = self.token(self.base)
        change = {"active": False}
        self.assertEqual(self.update(token, "AcmeProd", "u1", change,
                                     scheme="Bearer"), 401)
        self.assertEqual(self.update(token, "AcmeProd", "u1", change,
                                     proof="other"), 401)
        self.assertEqual(self.update(token, "AcmeSandbox", "u9", change), 404)
        self.assertNotIn("active", self.users["AcmeSandbox", "u9"])

    def test_disabling_stops_requests_and_keeps_users(self):
        token, before = self.token(self.base), {k: dict(v) for k, v in self.users.items()}
        self.connection["state"] = "disabled"
        self.assertEqual(self.update(token, "AcmeProd", "u1", {"active": False}), 401)
        self.assertEqual(self.token(self.base), "invalid_grant")
        self.assertEqual(self.users, before)


class SharedRecipient(unittest.TestCase):
    def setUp(self):
        details, provider, self.grant = examples(WORKLOAD)
        self.assertEqual(self.grant, {
            "iss": provider["workload_issuer"], "aud": details[0]["authorization_server"],
            "tenant": provider["tenant"], "aud_tenant": details[0]["aud_tenant"],
        })
        self.registrations = [self.grant.copy()]

    def eligible(self, grant, target):
        # Only signed claims reach this point. Eligibility still requires local policy.
        return (grant.get("aud_tenant") == target
                and sum(all(grant.get(k) == v for k, v in r.items())
                        for r in self.registrations) == 1)

    def test_shared_recipient_requires_signed_target(self):
        self.assertTrue(self.eligible(self.grant, "AcmeProd"))
        self.assertFalse(self.eligible(self.grant, "AcmeSandbox"))
        for member in ("iss", "aud", "tenant", "aud_tenant"):
            with self.subTest(member=member):
                self.assertFalse(self.eligible({k: v for k, v in self.grant.items()
                                                if k != member}, "AcmeProd"))
                changed = dict(self.grant, **{member: "other"})
                self.assertFalse(self.eligible(changed, "AcmeProd"))

    def test_same_source_two_targets_and_ambiguity(self):
        other = dict(self.grant, aud_tenant="AcmeSandbox")
        self.assertFalse(self.eligible(other, "AcmeSandbox"))
        self.registrations.append(other)
        self.assertTrue(self.eligible(other, "AcmeSandbox"))
        self.assertFalse(self.eligible(self.grant, "AcmeSandbox"))
        self.assertFalse(self.eligible(other, "AcmeProd"))
        self.registrations.append(self.grant.copy())
        self.assertFalse(self.eligible(self.grant, "AcmeProd"))

    @staticmethod
    def sign(registration, *, serves_one_tenant, state="active"):
        if state != "active":
            raise PermissionError
        # Sign the approved target whatever the receiving AS serves.
        return dict(registration)

    def test_disable_stops_local_issuance_and_local_acceptance_independently(self):
        outstanding = self.sign(self.grant, serves_one_tenant=True)
        for state in ("disabled", "removed"):
            with self.subTest(state=state), self.assertRaises(PermissionError):
                self.sign(self.grant, serves_one_tenant=True, state=state)
        # The recipient learns nothing about the publisher's local action.
        self.assertTrue(self.eligible(outstanding, "AcmeProd"))
        self.registrations.clear()
        self.assertFalse(self.eligible(outstanding, "AcmeProd"))

    def test_every_grant_carries_signed_target(self):
        for one in (True, False):
            with self.subTest(serves_one_tenant=one):
                grant = self.sign(self.grant, serves_one_tenant=one)
                self.assertEqual(grant.get("aud_tenant"), "AcmeProd")

    def test_reassigned_server_rejects_grant_without_target(self):
        # The AS served only AcmeProd when the grant was signed. Now it serves only AcmeSandbox.
        self.registrations = [dict(self.grant, aud_tenant="AcmeSandbox")]
        unsigned = {k: v for k, v in self.grant.items() if k != "aud_tenant"}
        self.assertFalse(self.eligible(unsigned, "AcmeSandbox"))
        self.assertFalse(self.eligible(self.grant, "AcmeSandbox"))


class ReceivingNamespace(unittest.TestCase):
    """An aud_tenant value names one application tenant under one receiving AS."""

    AS = "https://as.saas.example"
    PAYROLL = ("https://payroll.example", "P42")
    EXPENSES = ("https://expenses.example", "P42")

    @staticmethod
    def assign(assigned, server, aud_tenant, application_tenant):
        # The namespace is the receiving AS issuer, across application
        # origins, and it keeps every value it has ever assigned.
        key = (server, aud_tenant)
        if assigned.get(key, application_tenant) != application_tenant:
            return False
        assigned[key] = application_tenant
        return True

    @staticmethod
    def remove(assigned, registrations, server, aud_tenant):
        # Removing a registration does not free the value in assigned.
        registrations.discard((server, aud_tenant))

    def test_two_origins_cannot_share_a_value(self):
        assigned, registrations = {}, set()
        self.assertTrue(self.assign(assigned, self.AS, "P42", self.PAYROLL))
        registrations.add((self.AS, "P42"))
        self.assertFalse(self.assign(assigned, self.AS, "P42", self.EXPENSES))
        self.remove(assigned, registrations, self.AS, "P42")
        self.assertFalse(self.assign(assigned, self.AS, "P42", self.EXPENSES))
        self.assertTrue(self.assign(assigned, self.AS, "P42", self.PAYROLL))
        self.assertTrue(self.assign(assigned, self.AS, "E42", self.EXPENSES))
        self.assertTrue(self.assign(assigned, "https://as.expenses.example",
                                    "P42", self.EXPENSES))


class WorkloadSource(unittest.TestCase):
    """One signed source rule, including issuers dedicated to a tenant."""

    def test_source_is_explicit_for_both_issuer_shapes(self):
        _, config, grant = examples(WORKLOAD)
        for suffix in ("", "/AcmeBuilds"):
            issuer = config["workload_issuer"] + suffix
            with self.subTest(issuer=issuer):
                registered = (issuer, config["tenant"])
                def matches(claims):
                    return (claims.get("iss"), claims.get("tenant")) == registered
                signed = dict(grant, iss=issuer)
                self.assertTrue(matches(signed))
                self.assertFalse(matches(dict(signed, tenant="B10")))
                self.assertFalse(matches(dict(signed, iss="https://other.example")))
                del signed["tenant"]
                self.assertFalse(matches(signed))


class WorkloadIssuer(unittest.TestCase):
    """The response names the workload issuer but does not show who operates it."""

    def setUp(self):
        _, self.result, self.grant = examples(WORKLOAD)
        self.operators = {self.result["issuer"]: "Build",
                          self.result["workload_issuer"]: "Build",
                          "https://other.example": "Other"}
        self.fetched = []

    def accept(self, result, metadata):
        issuer = result["workload_issuer"]
        operator = self.operators.get(issuer)
        if issuer != result["issuer"] and (
                operator is None or operator != self.operators[result["issuer"]]):
            return None
        self.fetched.append(issuer)
        document = metadata.get(issuer, {})
        if document.get("issuer") != issuer or "jwks_uri" not in document:
            return None
        return issuer, document["jwks_uri"]

    @staticmethod
    def metadata(url, **changes):
        return {url: {"issuer": url, "jwks_uri": url + "/jwks", **changes}}

    def test_separate_issuer_signs_the_grants(self):
        issuer = self.result["workload_issuer"]
        self.assertNotEqual(issuer, self.result["issuer"])
        self.assertEqual(self.accept(self.result, self.metadata(issuer)),
                         (issuer, issuer + "/jwks"))
        self.assertEqual(self.grant["iss"], issuer)

    @staticmethod
    def may_return(tenants, issuer, workload_issuer, tenant):
        # One operator can assign the same identifier to two tenants at two issuers.
        named = tenants.get((workload_issuer, tenant))
        return named is not None and named == tenants[issuer, tenant]

    def test_tenant_is_the_same_at_both_issuers(self):
        issuer, workload = self.result["issuer"], self.result["workload_issuer"]
        tenants = {(issuer, "AcmeBuilds"): "Acme", (workload, "AcmeBuilds"): "Acme"}
        self.assertTrue(self.may_return(tenants, issuer, workload, "AcmeBuilds"))
        self.assertFalse(self.may_return(tenants | {(workload, "AcmeBuilds"): "Other"},
                                         issuer, workload, "AcmeBuilds"))
        self.assertFalse(self.may_return({(issuer, "AcmeBuilds"): "Acme"},
                                         issuer, workload, "AcmeBuilds"))

    def test_same_issuer_needs_no_further_operator_check(self):
        issuer = self.result["issuer"]
        result = dict(self.result, workload_issuer=issuer)
        self.assertIsNotNone(self.accept(result, self.metadata(issuer)))

    def test_issuer_of_another_operator_is_never_contacted(self):
        for issuer in ("https://other.example", "https://unknown.example"):
            with self.subTest(issuer=issuer):
                result = dict(self.result, workload_issuer=issuer)
                self.assertIsNone(self.accept(result, self.metadata(issuer)))
        self.assertEqual(self.fetched, [])

    def test_only_current_keys_of_the_workload_issuer_verify_grants(self):
        issuer, workload = self.result["issuer"], self.result["workload_issuer"]
        published = {issuer + "/jwks": {"setup"}, workload + "/jwks": {"w1"}}
        source = self.accept(self.result, self.metadata(issuer) | self.metadata(workload))

        def verifies(key):
            return key in published[source[1]]

        self.assertTrue(verifies("w1"))
        self.assertFalse(verifies("setup"))
        published[workload + "/jwks"] = {"w2"}  # Rotation leaves the source unchanged.
        self.assertEqual([verifies(key) for key in ("w1", "w2", "setup")],
                         [False, True, False])

    def test_metadata_must_match_and_name_a_key_source(self):
        issuer = self.result["workload_issuer"]
        other = self.metadata(issuer, issuer=self.result["issuer"])
        self.assertIsNone(self.accept(self.result, other))
        self.assertIsNone(self.accept(self.result, {issuer: {"issuer": issuer}}))


class WorkloadResumption(unittest.TestCase):
    """A suspended registration returns only through a permitted, fresh approval."""

    TERMS = {"tenant": "B9", "aud_tenant": "P42",
             "authorization_server": "https://as.payroll.example"}
    WORKLOAD_ISSUER = "https://workloads.build.example"

    @staticmethod
    def overlaps(a, b):
        # A grant from the same source for the same target could match both.
        return (a["tenant"], a["aud_tenant"]) == (b["tenant"], b["aud_tenant"])

    def approve(self, registrations, client, terms, *, fresh, verified,
                permitted=True, workload_issuer=WORKLOAD_ISSUER):
        if not (fresh and verified and permitted):
            raise PermissionError
        # The response, not the request, supplies the workload issuer.
        identical = [r for r in registrations
                     if r["client"] == client and r["terms"] == terms
                     and r["workload_issuer"] == workload_issuer]
        if any(self.overlaps(r["terms"], terms)
               for r in registrations if r not in identical):
            raise PermissionError
        if any(r["state"] == "active" for r in identical):
            return registrations  # An identical retry reuses the active record.
        kept = [r for r in registrations if r not in identical]
        return kept + [{"client": client, "terms": terms, "state": "active",
                        "workload_issuer": workload_issuer}]

    def test_identical_retry_reuses_active_registration(self):
        active = {"client": "payroll", "terms": self.TERMS, "state": "active",
                  "workload_issuer": self.WORKLOAD_ISSUER}
        after = self.approve([active], "payroll", dict(self.TERMS), fresh=True, verified=True)
        self.assertEqual(len(after), 1)
        self.assertIs(after[0], active)
        other = dict(self.TERMS, authorization_server="https://as2.example")
        with self.assertRaises(PermissionError):
            self.approve([active], "payroll", other, fresh=True, verified=True)

    def test_changed_workload_issuer_requires_removal(self):
        changed = dict(fresh=True, verified=True,
                       workload_issuer="https://workloads2.build.example")
        for state in ("active", "suspended"):
            with self.subTest(state=state):
                existing = {"client": "payroll", "terms": self.TERMS, "state": state,
                            "workload_issuer": self.WORKLOAD_ISSUER}
                with self.assertRaises(PermissionError):
                    self.approve([existing], "payroll", dict(self.TERMS), **changed)
                self.assertEqual(existing["state"], state)
        after, = self.approve([], "payroll", self.TERMS, **changed)
        self.assertEqual(after["workload_issuer"], changed["workload_issuer"])

    def test_conflicting_registration_prevents_replacement(self):
        suspended = {"client": "payroll", "terms": self.TERMS, "state": "suspended",
                     "workload_issuer": self.WORKLOAD_ISSUER}
        other = dict(suspended, client="another", state="active")
        with self.assertRaises(PermissionError):
            self.approve([suspended, other], "payroll", self.TERMS,
                         fresh=True, verified=True)
        self.assertEqual(suspended["state"], "suspended")

    def test_fresh_approval_replaces_identical_suspended_registration(self):
        suspended = [{"client": "payroll", "terms": self.TERMS,
                      "state": "suspended", "workload_issuer": self.WORKLOAD_ISSUER}]
        for fresh, verified, permitted in [(True, False, True), (False, True, True),
                                           (True, True, False)]:
            with self.assertRaises(PermissionError):
                self.approve(suspended, "payroll", self.TERMS, fresh=fresh,
                             verified=verified, permitted=permitted)
        replaced = self.approve(suspended, "payroll", self.TERMS, fresh=True, verified=True)
        self.assertEqual(replaced, [{"client": "payroll", "terms": self.TERMS,
                                     "state": "active",
                                     "workload_issuer": self.WORKLOAD_ISSUER}])
        with self.assertRaises(PermissionError):
            self.approve(suspended, "payroll-2", self.TERMS, fresh=True, verified=True)
        other = dict(self.TERMS, authorization_server="https://as2.example")
        with self.assertRaises(PermissionError):
            self.approve(suspended, "payroll", other, fresh=True, verified=True)


class SharedSignInValues(unittest.TestCase):
    """Only the values compared at sign-in select an SSO configuration."""

    @staticmethod
    def add(configs, key, aud_tenant):
        # A key that already selects another application tenant is ambiguous.
        if configs.get(key, aud_tenant) != aud_tenant:
            return False
        configs[key] = aud_tenant
        return True

    @staticmethod
    def example_rows():
        """Resolve provider names and client numbers in the example table."""
        text = " ".join(section("oidc-clients").split())
        clients = dict(re.findall(r"client (\d) is `([^`]+)`", text, re.I))
        issuers = dict(re.findall(r"(Login|Gatehouse) \(`([^`]+)`\)", text))
        rows = re.findall(r"^\| (\S+) \| (\S+) \| (\S+) \| (\d) \| (Yes|No) \|$",
                          section("oidc-clients"), re.M)
        return [(issuers[idp], tenant, aud_tenant, clients[number], allowed)
                for idp, tenant, aud_tenant, number, allowed in rows]

    def test_oidc_example_table(self):
        _, result = oidc_examples()
        rows = self.example_rows()
        self.assertEqual(len(rows), 6)
        document, = examples(section("client"))
        self.assertEqual(rows[0], (result["issuer"], result["tenant"], result["aud_tenant"],
                                   document["client_id"], "Yes"))
        used = {client for _, _, _, client, _ in rows}
        self.assertEqual(len(used), 2)
        for client in used:
            self.assertTrue(client.startswith(result["application"] + "/"))
            # A client identifier can reveal a tenant that it names.
            for _, tenant, aud_tenant, _, _ in rows:
                self.assertNotIn(tenant, client)
                self.assertNotIn(aud_tenant, client)
        configs, connected = {}, set()
        for issuer, tenant, aud_tenant, client, allowed in rows:
            # Each IdP assigns its own tenant identifiers.
            pair = (issuer, tenant, aud_tenant)
            self.assertNotIn(pair, connected)
            key = (issuer, client, tenant)
            self.assertEqual(self.add(configs, key, aud_tenant), allowed == "Yes")
            if allowed == "Yes":
                connected.add(pair)

    def test_oidc_example_keeps_customers_separate(self):
        login, dev = "https://login.example", "https://gatehouse.example"
        expected = {
            (login, "AcmeStaff"): {"AcmeProd", "AcmeSandbox"},
            (login, "BirchStaff"): {"BirchProd", "BirchSandbox"},
            (dev, "AcmeDev"): {"AcmeSandbox"},
        }
        connected = {}
        for issuer, tenant, aud_tenant, _, allowed in self.example_rows():
            self.assertIn(aud_tenant, expected[issuer, tenant])
            if allowed == "Yes":
                connected.setdefault((issuer, tenant), set()).add(aud_tenant)
        self.assertEqual(connected, expected)

    @staticmethod
    def ambiguous_saml(records, new):
        # Disabled configurations count, so their state is not considered.
        return any(r["aud_tenant"] != new["aud_tenant"] and r["idp"] == new["idp"]
                   and r["sp"] == new["sp"] and r["acs"] == new["acs"]
                   for r in records)

    def test_publisher_rejects_an_ambiguous_saml_configuration(self):
        shared, own = "https://payroll.example/acs", "https://payroll.example/acs/AcmeSandbox"
        record = {"aud_tenant": "AcmeProd", "idp": "https://login.example/saml/AcmeStaff",
                  "sp": "https://payroll.example/sp", "acs": shared, "state": "active"}
        new = dict(record, aud_tenant="AcmeSandbox", acs=shared)
        for state in ("active", "disabled"):
            with self.subTest(state=state):
                self.assertTrue(self.ambiguous_saml([dict(record, state=state)], new))
        for change in ({"acs": own}, {"sp": "https://payroll.example/sp/AcmeSandbox"},
                       {"idp": "https://login.example/saml/Contractors"},
                       {"aud_tenant": "AcmeProd"}):
            with self.subTest(change=change):
                self.assertFalse(self.ambiguous_saml([record], dict(new, **change)))

    def test_disabling_at_the_publisher_stops_sign_in(self):
        # AcmeProd is committed. Setup for AcmeSandbox with the same client must not be.
        key = ("https://login.example", "payroll", "AcmeStaff")
        publisher = {}  # (key, application tenant) -> state
        for aud_tenant in ("AcmeProd", "AcmeSandbox"):
            if self.add({k: t for k, t in publisher}, key, aud_tenant):
                publisher[key, aud_tenant] = "active"
        self.assertEqual(list(publisher), [(key, "AcmeProd")])
        publisher[key, "AcmeProd"] = "disabled"
        # The check before a sign-in code does not know the application tenant.
        self.assertFalse(any(k == key and state == "active"
                             for (k, _), state in publisher.items()))
        # A disabled configuration still blocks another application tenant.
        self.assertFalse(self.add({k: t for k, t in publisher}, key, "AcmeSandbox"))

    def test_saml_shared_audience_and_location(self):
        staff = "https://login.example/saml/AcmeStaff"
        contractors = "https://login.example/saml/Contractors"
        audience = "https://payroll.example/sp"
        acs = "https://payroll.example/acs"
        configs = {}
        self.assertTrue(self.add(configs, (staff, audience, acs), "AcmeProd"))
        self.assertTrue(self.add(configs, (contractors, audience, acs), "AcmeSandbox"))
        # A third configuration with the same issuer, audience and location.
        self.assertFalse(self.add(configs, (staff, audience, acs), "P77"))
        self.assertTrue(self.add(configs, (staff, audience, acs + "/P77"),
                                 "P77"))

    @staticmethod
    def sign_in(configs, key, intended=None):
        # Select the configuration, then compare it with the tenant sign-in started for.
        selected = configs.get(key)
        if selected is None or intended not in (None, selected):
            return None
        return selected

    @staticmethod
    def id_token_tenant(configs, client, token):
        # The audience is a string or an array. The client identifier selects.
        audience = token.get("aud", [])
        if client not in ([audience] if isinstance(audience, str) else audience):
            return None
        # The aud_tenant claim is compared with the configuration. It selects nothing.
        if not all(isinstance(token.get(name), str) for name in ("tenant", "aud_tenant")):
            return None
        selected = configs.get((token.get("iss"), client, token.get("tenant")))
        if selected is None or token.get("aud_tenant") != selected:
            return None
        return selected

    def test_id_token_names_the_application_tenant(self):
        _, result = oidc_examples()
        key = (result["issuer"], "payroll", result["tenant"])
        application = {key: result["aud_tenant"]}
        token = dict(zip(("iss", "aud", "tenant"), key), aud_tenant="AcmeProd")
        for audience in ("payroll", ["payroll"]):
            with self.subTest(audience=audience):
                self.assertEqual(self.id_token_tenant(
                    application, "payroll", dict(token, aud=audience)), "AcmeProd")
        for audience in ("payroll-AcmeSandbox", ["payroll-AcmeSandbox"], []):
            with self.subTest(audience=audience):
                self.assertIsNone(self.id_token_tenant(
                    application, "payroll", dict(token, aud=audience)))
        # Only the publisher removed AcmeProd. It then configured AcmeSandbox with the same client.
        self.assertIsNone(self.id_token_tenant(
            application, "payroll", dict(token, aud_tenant="AcmeSandbox")))
        for name in ("tenant", "aud_tenant"):
            for value in ([token[name]], token[name].lower(), None):
                with self.subTest(claim=name, value=value):
                    changed = dict(token, **{name: value})
                    self.assertIsNone(self.id_token_tenant(application, "payroll", changed))
        for claim in token:
            with self.subTest(missing=claim):
                self.assertIsNone(self.id_token_tenant(
                    application, "payroll", {k: v for k, v in token.items() if k != claim}))

    def test_sign_in_through_another_tenants_configuration(self):
        document, = examples(section("client"))
        oidc = {(issuer, client, tenant): aud_tenant
                for issuer, tenant, aud_tenant, client, allowed in self.example_rows()
                if allowed == "Yes"}
        audience, acs = "https://payroll.example/sp", "https://payroll.example/acs"
        contractors = "https://login.example/saml/Contractors"
        saml = {("https://login.example/saml/AcmeStaff", audience, acs): "AcmeProd",
                (contractors, audience, acs): "AcmeSandbox"}
        # The developer IdP signs users in to the sandbox only.
        oidc_key = ("https://gatehouse.example", document["client_id"], "AcmeDev")
        login_key = ("https://login.example", document["client_id"], "AcmeStaff")
        self.assertEqual(self.sign_in(oidc, login_key), "AcmeProd")
        for name, configs, key in (("oidc", oidc, oidc_key),
                                  ("saml", saml, (contractors, audience, acs))):
            with self.subTest(protocol=name):
                self.assertIsNone(self.sign_in(configs, key, intended="AcmeProd"))
                self.assertEqual(self.sign_in(configs, key, intended="AcmeSandbox"), "AcmeSandbox")
                self.assertEqual(self.sign_in(configs, key), "AcmeSandbox")


if __name__ == "__main__":
    unittest.main()
