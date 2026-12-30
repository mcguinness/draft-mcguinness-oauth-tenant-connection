"""Executable decision examples. OAuth and signature validation are assumed."""

import re
import unittest
from dataclasses import dataclass, replace
from unittest.mock import patch
from urllib.parse import urlsplit

from check_examples import (CLIENT, PROVISIONER, SAML, SCIM, TYPE_PREFIX, WORKLOAD,
                            examples, fixture, oidc_examples, section)

OIDC = section("oidc")


class DraftRequirements(unittest.TestCase):
    """Keep normative clauses in sync with the decisions modeled below."""

    def test_failed_metadata_validation_requires_discard(self):
        text = " ".join(section("saml-refresh").split())
        self.assertIn("If the retrieved metadata fails validation, the provider MUST "
                      "discard it.", text)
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
                      "before retrieving the document.", text)
        self.assertIn("MUST reject the document if the redirect URIs or `jwks_uri` have "
                      "another origin", text)
        self.assertIn("apply whenever the authorization server uses a Client ID Metadata "
                      "Document, including for a client that it registered in advance", text)
        self.assertIn("The document MUST list `private_key_jwt` as a supported client "
                      "authentication method. The authorization server MUST reject a "
                      "document that does not meet this requirement.", text)
        self.assertIn("Permission for all tenants is given once for a client identifier",
                      text)
        self.assertIn("nor a Client ID Metadata Document alone grants permission", text)
        self.assertIn("If the publisher has not registered the client in advance, the "
                      "client MUST NOT send a pushed authorization request unless the "
                      "metadata also contains `client_id_metadata_document_supported` with "
                      "the value `true`", " ".join(section("discovery").split()))

    def test_connection_assertion_replaces_client_authentication(self):
        text = " ".join(section("assertion-request").split())
        self.assertRegex(text, r"the assertion signature replaces the client authentication "
                         r"that Section 5 of \S+ requires of a client that supports "
                         r"`private_key_jwt`\. The authorization server MUST NOT require a "
                         r"separate client assertion\.")

    def test_unusable_client_metadata_has_the_same_errors_everywhere(self):
        for anchor in ("par-error", "token-error", "assertion-error"):
            with self.subTest(anchor=anchor):
                error, = re.findall(r"^`invalid_client`\n: (.*?)\n\n", section(anchor),
                                    re.M | re.S)
                self.assertIn("Client ID Metadata Document is not acceptable",
                              " ".join(error.split()))
                self.assertIn("503" if anchor == "par-error" else "{{par-error}}", error)

    def test_disabled_workload_registration_stops_issuance(self):
        text = " ".join(section("workload-disable").split())
        self.assertIn("The publisher MUST stop issuing grants for a registration "
                      "when it disables or removes that registration", text)

    def test_assertion_resource_selects_the_connection(self):
        text = " ".join(section("assertion-processing").split())
        self.assertIn("exactly one active connection matches the `iss`, `tenant`, and "
                      "`aud_tenant` claims and gives the application access to the "
                      "resource identified by the `resource` claim", text)
        self.assertIn("They are compared exactly ({{details}}). A connection gives "
                      "access only to resources that the specification for the service "
                      "allows ({{profiles}}).", text)
        self.assertNotIn("authorization_details", text)
        self.assertIn("The access token is valid only at the requested `resource`, for "
                      "this client and connection.",
                      " ".join(section("assertion-response").split()))

    def test_only_the_setup_token_reads_the_configuration(self):
        self.assertIn("An assertion gives no access to the tenant configuration endpoint "
                      "({{read}}). The application reads the configuration only with the "
                      "access token issued during setup.",
                      " ".join(section("assertion-scope").split()))
        self.assertIn("| Token expired before the configuration request succeeded | "
                      "Discard the unfinished setup and start a new authorization with "
                      "the same details. |", section("recovery"))
        self.assertIn("Of the services in this document, only user provisioning uses them",
                      " ".join(section("access").split()))

    def test_assertion_response_uses_the_recorded_details(self):
        text = " ".join(section("assertion-response").split())
        self.assertIn("contains the complete array that the publisher recorded for the "
                      "connection", text)
        self.assertIn("inconsistent if the `type`, `tenant`, or `aud_tenant` member does "
                      "not match the service record of the connection for which the "
                      "application requested the token", text)
        self.assertIn("Other members can differ if the publisher updated or "
                      "re-established the connection and the application still has an "
                      "earlier configuration", text)

    def test_unavailable_resource_is_not_distinguished(self):
        text = " ".join(section("assertion-error").split())
        self.assertIn("there is not exactly one active connection that matches the "
                      "assertion and gives access to the signed resource", text)
        self.assertRegex(text, r"`invalid_target` : The assertion is valid, but the "
                         r"`resource` parameter does not match the `resource` claim\.")

    def test_additional_services_keep_resources_unambiguous(self):
        text = " ".join(section("profiles").split())
        self.assertIn("Each resource that connection assertions give access to MUST have "
                      "its own identifier, distinct from the configuration endpoint", text)
        self.assertIn("If a service can share a URL with another service, such as a SCIM "
                      "base URI, its profile MUST define a different resource identifier "
                      "and specify how the application obtains and validates both the "
                      "identifier and the URL. The publisher then uses the access token, "
                      "not the URL, to determine which resource a request can access.",
                      text)
        self.assertIn("A publisher MUST NOT use the same resource identifier "
                      "for more than one service type, even after it removes the "
                      "connections that used it", text)

    def test_required_assertion_support_is_advertised(self):
        self.assertIn("Its metadata MUST include the values that {{discovery}} requires "
                      "for connection assertions. Before PAR, the application MUST check "
                      "for these values.", " ".join(section("scim-access").split()))
        self.assertIn("A profile that requires the publisher to accept connection "
                      "assertions MUST also require its metadata to include the values "
                      "that {{discovery}} requires for them.",
                      " ".join(section("profiles").split()))

    def test_assertion_request_can_be_repeated_after_a_failure(self):
        self.assertIn("After such a response, or if the response is lost, the application "
                      "can send a new assertion with a new `jti` value. The restrictions "
                      "on retries in {{recovery}} apply only to setup requests.",
                      " ".join(section("assertion-error").split()))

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
        self.assertRegex(text, r"401 `invalid_dpop_proof` : [^.]*DPoP authentication "
                         r"scheme, but the DPoP proof is missing or invalid")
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


# Services that permit first contact, and whether each of them also accepts a
# tenant pair confirmation made for another service. Workload is not listed.
FIRST_CONTACT = {"saml": True, "oidc": True, "scim": True}
SETUP_PURPOSES = {"single sign-on", "user provisioning"}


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
    scope: frozenset  # allowed uses, or None for a confirmation without limits
    current: bool = True
    verified_by: str = ""  # how the correspondence was established
    authoritative: bool = False  # a directory's authority for tenant ownership
    independent_of_peer: bool = False  # a directory the peer does not control
    pair_only: bool = False  # a tenant pair confirmation, wherever recorded
    confirmed_by: str = "contact"  # or "directory", kept wherever it is recorded
    made_for: str = ""  # the service being set up when the pair was confirmed
    reuse_stated: bool = False  # the contact was told that the answer can be reused
    operator_info: tuple = ()  # trusted sources that map qualified identifiers
    workload_assignment: bool = False  # optional evidence under local policy
    contact: str = ""  # the person who confirmed the tenant, if any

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
        if (self.source not in ("onboarding", "directory", "federation", "first contact")
                or self.verified_by not in ("independent", "first contact")
                or (self.source == "directory" and not self.independent_of_peer)):
            return False
        if (self.pair_only or "first contact" in (self.source, self.verified_by)
                or (self.source == "directory" and not self.authoritative)):
            if service not in FIRST_CONTACT or purpose not in SETUP_PURPOSES:
                return False
            if self.confirmed_by == "directory" and not self.independent_of_peer:
                return False
            # Only a customer contact has to be told about reuse.
            told = self.reuse_stated or self.confirmed_by == "directory"
            if service != self.made_for and not (FIRST_CONTACT[service] and told):
                return False
            return self.scope is None or (service, purpose) in self.scope
        return self.scope is not None and (service, purpose) in self.scope


class Provider:
    """Local decisions for fixed service terms, assuming client permission at PAR."""

    def __init__(self, evidence, *, require_assignment=False):
        self.evidence = evidence
        self.require_assignment = require_assignment
        self.records = {}
        self.pending = {}
        self.disabled = set()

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

    def eligible(self, tenants, service, purpose, administrators=()):
        if not self.evidence.covers(tenants, service, purpose):
            return False
        # A reused check is compared with the current administrators.
        if self.evidence.contact in administrators:
            return False
        # Local policy can also require evidence of the workload assignment.
        return not (service == "workload" and self.require_assignment
                    and not self.evidence.workload_assignment)

    def approve(self, tenants, service, purpose, client, permissions, *, lift=False,
                administrators=()):
        key = (tenants, service)
        if (not self.authorized(tenants, service, permissions)
                or (key in self.disabled and not lift)
                or not self.eligible(tenants, service, purpose, administrators)):
            raise PermissionError
        # Both SSO methods require removal of a disabled configuration first.
        affected = self.affected(key)
        if service in ("saml", "oidc") and affected.intersection(self.records):
            if key in self.disabled or key not in self.records:
                raise PermissionError
        handle = object()
        # Keep the approving administrator's permissions to recheck at commit.
        self.pending[handle] = key, purpose, client, lift, permissions, administrators
        return handle

    def may_proceed(self, handle):
        """Repeat the checks before a step, such as a poll, without a change."""
        if handle not in self.pending:
            return False
        return self.permitted(*self.pending[handle])

    def permitted(self, key, purpose, client, lift, permissions, administrators):
        # Approval and authority, evidence, client, conflicts and prohibitions.
        return (self.authorized(*key, permissions)
                and (key not in self.disabled or lift)
                and self.eligible(*key, purpose, administrators)
                and self.records.get(key, client) == client
                and not (self.affected(key) - {key}).intersection(self.records))

    def commit(self, handle):
        if handle not in self.pending:
            raise PermissionError
        setup = self.pending.pop(handle)
        if not self.permitted(*setup):
            raise PermissionError
        key, _, client, lift, *_ = setup
        if lift:
            self.disabled.difference_update(self.affected(key))
        self.records[key] = client

    def reenable(self, key, purpose, permissions, administrators=()):
        """Re-enable a disabled SSO configuration without a new setup."""
        if (key[1] not in ("saml", "oidc") or key not in self.disabled
                or key not in self.records
                or not self.permitted(key, purpose, self.records[key], True, permissions,
                                      administrators)):
            raise PermissionError
        self.disabled.difference_update(self.affected(key))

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
                        {app: "Acme", (peer[0], "A66"): "Acme"}):
            with self.assertRaises(PermissionError):
                Evidence.from_records(self.tenants, records, self.scope)
        ownership = Evidence.from_records(self.tenants, {app: "Acme", peer: "Acme"},
                                          self.scope)
        self.assertTrue(ownership.covers(self.tenants, *self.sign_in))
        self.assertTrue(ownership.covers(self.tenants, *self.trust))
        # Common ownership alone grants no authority for workload trust.
        side = Provider(ownership)
        other = {("workload", replace(self.tenants, aud_tenant="P99"))}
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

    def confirmation(self, made_for="saml", scope=None, **values):
        """An answer from a customer contact who was told that it can be reused."""
        return replace(Evidence(self.tenants, "first contact", scope, pair_only=True,
                                verified_by="independent", made_for=made_for,
                                reuse_stated=True, contact="Lee"), **values)

    def reversed_roles(self):
        """The tenants of the provisioning example and the mapping of Payroll's names."""
        _, result = examples(SCIM)
        tenants = Tenants(**{k: result[k] for k in Tenants.__annotations__})
        payroll = {(self.tenants.application, self.tenants.aud_tenant): "customer 7",
                   (tenants.issuer, tenants.tenant): "customer 7"}
        return tenants, payroll

    def test_confirmation_belongs_to_the_pair(self):
        for made_for in FIRST_CONTACT:
            pair = self.confirmation(made_for)
            for request in (self.sign_in, ("oidc", "single sign-on"), self.provisioning):
                with self.subTest(made_for=made_for, request=request):
                    self.assertTrue(pair.covers(self.tenants, *request))
                    for change in ({"tenant": "A66"}, {"aud_tenant": "P99"}):
                        self.assertFalse(pair.covers(replace(self.tenants, **change), *request))
                    self.assertFalse(replace(pair, current=False).covers(self.tenants, *request))
                    self.assertFalse(pair.covers(self.tenants, request[0], "migration"))

    def test_confirmation_limits_and_missing_statement(self):
        limited = self.confirmation(scope=frozenset([self.sign_in]))
        untold = self.confirmation(reuse_stated=False)
        for pair in (limited, untold):
            self.assertTrue(pair.covers(self.tenants, *self.sign_in))
            self.assertFalse(pair.covers(self.tenants, *self.provisioning))

    def test_confirmation_never_supports_workload_trust(self):
        for source in ("first contact", "directory", "onboarding", "federation"):
            for scope in (None, self.scope):
                with self.subTest(source=source, scope=scope):
                    pair = self.confirmation("workload", scope, source=source,
                                             authoritative=True, independent_of_peer=True,
                                             workload_assignment=True)
                    self.assertFalse(pair.covers(self.tenants, *self.trust))

    def test_new_service_opts_in_to_earlier_confirmations(self):
        request = ("payments", "single sign-on")
        for policy, accepted, reused in ((None, False, False), (False, True, False),
                                         (True, True, True)):
            services = {} if policy is None else {"payments": policy}
            with self.subTest(policy=policy), patch.dict(FIRST_CONTACT, services):
                self.assertEqual(self.confirmation("payments").covers(self.tenants, *request),
                                 accepted)
                self.assertEqual(self.confirmation().covers(self.tenants, *request), reused)

    def test_role_reversal_needs_the_same_tenant(self):
        tenants, payroll = self.reversed_roles()
        old = (self.tenants.application, self.tenants.aud_tenant)
        new = (tenants.issuer, tenants.tenant)
        self.assertEqual(old[1], new[1])  # equal identifiers alone prove nothing
        for pair in (self.confirmation(), replace(self.evidence,
                                                  scope=frozenset([self.provisioning]))):
            for info, expected in (((payroll,), True), ((), False),
                                   (({old: "customer 7"},), False),
                                   (({old: "customer 7", new: "customer 8"},), False),
                                   ((payroll, {old: "customer 7", new: "customer 8"}), False)):
                with self.subTest(source=pair.source, info=info):
                    mapped = replace(pair, operator_info=info)
                    self.assertEqual(mapped.covers(tenants, *self.provisioning), expected)

    def test_confirmations_do_not_chain(self):
        # A17 with P42 and P42 with B9 do not relate A17 with B9.
        third = replace(self.tenants, issuer="https://build.example", tenant="B9")
        relates = replace(self.tenants, application=self.tenants.issuer,
                          aud_tenant=self.tenants.tenant, issuer=third.issuer,
                          tenant=third.tenant)
        for tenants in (self.tenants, third):
            pair = self.confirmation(tenants=tenants)
            self.assertTrue(pair.covers(tenants, *self.provisioning))
            self.assertFalse(pair.covers(relates, *self.provisioning))

    def test_provisioning_after_sso_has_its_own_administrator(self):
        tenants, payroll = self.reversed_roles()
        side = Provider(self.confirmation(operator_info=(payroll,)))
        side.commit(side.approve(self.tenants, *self.sign_in, "login", {"saml"},
                                 administrators=("Kim",)))
        args = (tenants, *self.provisioning, "provision")
        # The SSO administrator and the contact cannot approve provisioning.
        with self.assertRaises(PermissionError):
            side.approve(*args, {"saml"}, administrators=("Kim",))
        with self.assertRaises(PermissionError):
            side.approve(*args, {"scim"}, administrators=("Lee",))
        self.assertEqual(list(side.records), [(self.tenants, "saml")])
        side.commit(side.approve(*args, {"scim"}, administrators=("Ana",)))
        self.assertEqual(len(side.records), 2)
        # The evidence outlasts a connection but restores nothing.
        side.disable((tenants, "scim"))
        side.remove((tenants, "scim"))
        self.assertTrue(side.evidence.covers(tenants, *self.provisioning))
        with self.assertRaises(PermissionError):
            side.approve(*args, {"scim"}, administrators=("Ana",))
        self.assertEqual(list(side.records), [(self.tenants, "saml")])

    def test_reused_contact_check_is_compared_with_the_new_administrator(self):
        checked = self.confirmation()
        args = (self.tenants, *self.sign_in, "login", {"saml"})
        side = Provider(checked)
        side.approve(*args, administrators=("Kim",))  # times out
        with self.assertRaises(PermissionError):
            side.approve(*args, administrators=("Lee",))
        # The comparison is repeated at commit.
        side = Provider(replace(checked, contact="Ana"))
        pending = side.approve(*args, administrators=("Lee",))
        side.evidence = checked
        with self.assertRaises(PermissionError):
            side.commit(pending)
        self.assertFalse(side.records)

    def test_directory_reuse_depends_on_what_it_established(self):
        directory = replace(self.evidence, source="directory", authoritative=True,
                            independent_of_peer=True)
        for request in (self.sign_in, self.trust):
            self.assertTrue(directory.covers(self.tenants, *request))
        self.assertFalse(directory.covers(self.tenants, "saml", "migration"))
        self.assertFalse(replace(directory, current=False).covers(self.tenants, *self.sign_in))
        # Ownership evidence grants no authority for workload trust.
        with self.assertRaises(PermissionError):
            Provider(directory).approve(self.tenants, *self.trust, "build", {"workload"})
        # Recording a tenant pair confirmation does not turn it into ownership evidence.
        for source in ("directory", "onboarding", "federation"):
            with self.subTest(source=source):
                check = replace(directory, source=source, verified_by="independent",
                                pair_only=True, made_for="saml")
                self.assertTrue(check.covers(self.tenants, *self.sign_in))
                self.assertFalse(check.covers(self.tenants, *self.trust))
                check = replace(check, scope=frozenset([self.sign_in]))
                self.assertTrue(check.covers(self.tenants, *self.sign_in))
                check = replace(check, scope=frozenset([self.trust]))
                self.assertFalse(check.covers(self.tenants, *self.trust))

    def test_reenabling_sso_can_reuse_a_confirmation(self):
        key = (self.tenants, "saml")
        purpose = self.sign_in[1]
        side = Provider(self.confirmation())
        side.commit(side.approve(*key, purpose, "login", {"saml"}, administrators=("Kim",)))
        side.disable(key)
        # The confirmation does not re-enable the service by itself.
        self.assertIn(key, side.disabled)
        for permissions, administrator in (({"scim"}, "Kim"), ({"saml"}, "Lee")):
            with self.assertRaises(PermissionError):
                side.reenable(key, purpose, permissions, (administrator,))
        valid = side.evidence
        side.evidence = replace(valid, current=False)
        with self.assertRaises(PermissionError):
            side.reenable(key, purpose, {"saml"}, ("Kim",))
        side.evidence = valid
        self.assertIn(key, side.disabled)
        side.reenable(key, purpose, {"saml"}, ("Kim",))
        self.assertNotIn(key, side.disabled)
        self.assertEqual(side.records, {key: "login"})

    def test_directory_confirmation_needs_no_statement_to_a_contact(self):
        tenants, payroll = self.reversed_roles()
        lookup = Evidence(self.tenants, "directory", None, verified_by="independent",
                          independent_of_peer=True, confirmed_by="directory",
                          made_for="saml", operator_info=(payroll,))
        # Where the result is recorded does not change who confirmed the pair.
        for source in ("directory", "onboarding", "federation"):
            with self.subTest(source=source):
                stored = replace(lookup, source=source, pair_only=True)
                self.assertTrue(stored.covers(self.tenants, *self.sign_in))
                self.assertTrue(stored.covers(tenants, *self.provisioning))
                self.assertFalse(stored.covers(self.tenants, *self.trust))
                peer_run = replace(stored, independent_of_peer=False)
                self.assertFalse(peer_run.covers(self.tenants, *self.sign_in))
                answer = replace(stored, confirmed_by="contact")
                self.assertTrue(answer.covers(self.tenants, *self.sign_in))
                self.assertFalse(answer.covers(tenants, *self.provisioning))
                answer = replace(answer, reuse_stated=True)
                self.assertTrue(answer.covers(tenants, *self.provisioning))

    def test_directory_authority_and_independence(self):
        directory = replace(self.evidence, source="directory", authoritative=True,
                            independent_of_peer=True)
        args = (self.tenants, *self.trust, "build", self.build)
        side = Provider(directory)
        side.commit(side.approve(*args))
        for change in ({"authoritative": False}, {"independent_of_peer": False}):
            with self.subTest(change=change), self.assertRaises(PermissionError):
                Provider(replace(directory, **change)).approve(*args)
        # Without authority for ownership, a directory only confirms a tenant pair.
        lookup = replace(directory, authoritative=False, made_for="saml")
        self.assertFalse(lookup.covers(self.tenants, *self.trust))
        self.assertTrue(lookup.covers(self.tenants, *self.sign_in))
        peer_run = replace(lookup, independent_of_peer=False)
        self.assertFalse(peer_run.covers(self.tenants, *self.sign_in))

    def test_no_record_launders_an_approval_or_service_record(self):
        for basis in ("", "approval", "service record", "configuration result"):
            for source in ("directory", "onboarding", "federation", "first contact"):
                evidence = replace(self.evidence, source=source, verified_by=basis,
                                   authoritative=True, independent_of_peer=True)
                for pair_only in (False, True):
                    with self.subTest(basis=basis, source=source, pair_only=pair_only):
                        check = replace(evidence, pair_only=pair_only, made_for="saml")
                        with self.assertRaises(PermissionError):
                            Provider(check).approve(self.tenants, *self.trust, "build",
                                                    self.build)
                        check = replace(check, scope=frozenset([self.sign_in]))
                        self.assertFalse(check.covers(self.tenants, *self.sign_in))
        # Calling an approval a tenant pair confirmation does not make it evidence.
        check = replace(self.evidence, source="approval", pair_only=True, made_for="saml",
                        scope=frozenset([self.sign_in]))
        self.assertFalse(check.covers(self.tenants, *self.sign_in))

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
        # An SSO configuration re-verified with a customer contact stays first contact.
        recreated = replace(federation, scope=self.scope, made_for="saml",
                            verified_by="first contact")
        self.assertTrue(recreated.covers(self.tenants, *self.sign_in))
        self.assertFalse(recreated.covers(self.tenants, *self.trust))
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

        for change in ({"aud_tenant": "P99"}, {"tenant": "A66"},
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
        first = self.confirmation()
        app, publisher = Provider(first), Provider(first)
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
        side = Provider(self.evidence)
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


class CustomerContact(unittest.TestCase):
    """The person who confirms a tenant is not the administrator being checked."""

    @staticmethod
    def may_confirm(contact, administrators, person_of):
        # Compare the people the provider has identified, not accounts.
        return person_of[contact] not in {person_of[a] for a in administrators}

    def test_contact_is_a_different_person(self):
        person_of = {"msp@acme": "Kim", "kim@msp": "Kim", "it@acme": "Lee", "sec@acme": "Ana"}
        self.assertTrue(self.may_confirm("sec@acme", ["kim@msp"], person_of))
        self.assertFalse(self.may_confirm("kim@msp", ["kim@msp"], person_of))
        # Another account of the same person.
        self.assertFalse(self.may_confirm("msp@acme", ["kim@msp"], person_of))
        # Neither the requester nor the administrator who approves.
        self.assertFalse(self.may_confirm("it@acme", ["it@acme", "kim@msp"], person_of))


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
    """Use the registered redirect URIs and a trusted per-tenant mapping."""

    def setUp(self):
        self.registration = fixture("client-registration.json")
        (self.detail,), _ = oidc_examples()
        self.issuer = "https://login.example/A17"
        self.issuers = {"A17": self.issuer, "A66": "https://login.example/A66"}
        self.config = dict(issuer=self.issuer, tenant="A17", aud_tenant="P42",
                          client_id=self.registration["client_id"])

    @staticmethod
    def may_issue_code(active_configs, issuer, registration, tenant, redirect_uri):
        # The configuration decides whether to sign in; the registration decides where to return.
        return (("oidc", issuer, registration["client_id"], tenant) in active_configs
                and redirect_uri in registration["redirect_uris"])

    def may_push(self, config, approval):
        return (self.issuers.get(config["tenant"]) == config["issuer"]
                and config == approval)

    def test_approval_covers_every_configuration_value_before_par(self):
        self.assertTrue(self.may_push(self.config, self.config.copy()))
        for field in self.config:
            with self.subTest(field=field):
                approval = self.config.copy()
                del approval[field]
                self.assertFalse(self.may_push(self.config, approval))
                self.assertFalse(self.may_push(self.config, dict(self.config, **{field: "other"})))

    def test_approval_cannot_establish_issuer_assignment(self):
        wrong = dict(self.config, issuer=self.issuers["A66"])
        self.assertFalse(self.may_push(wrong, wrong.copy()))

    def test_sign_in_needs_an_active_configuration_and_a_registered_callback(self):
        client, new = self.registration, "https://payroll.example/eu/callback"
        issuer = "https://login.example"
        config = ("oidc", issuer, client["client_id"], "A17")
        for uri in client["redirect_uris"]:
            self.assertTrue(self.may_issue_code({config}, issuer, client, "A17", uri))
        self.assertFalse(self.may_issue_code({config}, issuer, client, "A17", new))
        # A registration change applies to the configuration without a new setup.
        changed = dict(client, redirect_uris=[new])
        self.assertTrue(self.may_issue_code({config}, issuer, changed, "A17", new))
        # A registered callback does not replace the configuration.
        uri = client["redirect_uris"][0]
        self.assertFalse(self.may_issue_code({config}, issuer, client, "A66", uri))
        self.assertFalse(self.may_issue_code({config}, self.issuer, client, "A17", uri))
        self.assertFalse(self.may_issue_code(set(), issuer, client, "A17", uri))
        # Neither does a SAML configuration for the same client and tenants.
        saml = {("saml", *config[1:])}
        self.assertFalse(self.may_issue_code(saml, issuer, client, "A17", uri))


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
    """The request suggests an issuer, a tenant and a service. Nothing more."""

    IDP = "https://login.example"
    SAML, OIDC = TYPE_PREFIX + "saml", TYPE_PREFIX + "oidc"

    def setUp(self):
        self.fetched = []
        self.issuers = {self.IDP: "several", self.IDP + "/A17": "A17"}
        # Payroll's own records of which customer owns each tenant.
        self.owners = {"P42": "acme", (self.IDP, "A17"): "acme",
                       (self.IDP + "/A17", "A17"): "acme",
                       (self.IDP + "/A17", "A18"): "acme",
                       (self.IDP, "X66"): "mallory"}

    def verify_issuer(self, issuer, tenant):
        # A per-tenant issuer is trusted only for the tenant assigned to it.
        if issuer not in self.issuers or self.issuers[issuer] not in ("several", tenant):
            raise PermissionError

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
        terms = {"iss": values["iss"],
                 "tenant": values.get("tenant", admin.get("tenant")),
                 "type": values.get("type", admin.get("type")),
                 "aud_tenant": admin["aud_tenant"]}
        if terms["type"] not in (self.SAML, self.OIDC):
            raise PermissionError
        self.verify_issuer(terms["iss"], terms["tenant"])
        self.fetched.append(terms["iss"])
        owner = self.owners.get((terms["iss"], terms["tenant"]))
        if not owner or owner != self.owners.get(terms["aud_tenant"]):
            raise PermissionError
        if approved_in_advance is not None:
            if terms != approved_in_advance:
                raise PermissionError
        elif not admin.get("approves"):
            raise PermissionError
        return terms

    ADMIN = {"authenticated_after_request": True, "approves": True, "aud_tenant": "P42"}

    def request(self, **changes):
        values = dict({"iss": self.IDP, "tenant": "A17", "type": self.SAML}, **changes)
        return [(name, value) for name, value in values.items() if value is not None]

    def test_request_prefills_the_terms(self):
        self.assertEqual(self.start(self.request(), self.ADMIN), {
            "iss": self.IDP, "tenant": "A17", "type": self.SAML, "aud_tenant": "P42"})

    def test_untrusted_issuer_is_never_contacted(self):
        with self.assertRaises(PermissionError):
            self.start(self.request(iss="https://attacker.example"), self.ADMIN)
        self.assertEqual(self.fetched, [])

    def test_tenant_of_another_customer_is_refused(self):
        # The administrator approves, but Payroll's own records do not match.
        with self.assertRaises(PermissionError):
            self.start(self.request(tenant="X66"), self.ADMIN)

    def test_administrator_authenticates_and_approves_at_the_application(self):
        for missing in ("authenticated_after_request", "approves"):
            with self.subTest(missing=missing), self.assertRaises(PermissionError):
                self.start(self.request(), dict(self.ADMIN, **{missing: False}))

    def test_request_cannot_choose_the_application_tenant(self):
        self.owners["P43"] = "acme"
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

    def test_per_tenant_issuer_is_verified_with_the_supplied_tenant(self):
        request = self.request(iss=self.IDP + "/A17", tenant=None)
        terms = self.start(request, dict(self.ADMIN, tenant="A17"))
        self.assertEqual((terms["iss"], terms["tenant"]), (self.IDP + "/A17", "A17"))
        self.fetched.clear()
        with self.assertRaises(PermissionError):  # Same customer, wrong assignment.
            self.start(request, dict(self.ADMIN, tenant="A18"))
        self.assertEqual(self.fetched, [])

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
                if line.startswith("|") and "{{evidence}}" in line]
        _, application, publisher = [cell.strip() for cell in row.strip("|").split("|")]
        for schedule in (application, publisher):
            self.assertIn("before requesting approval", schedule.lower())
        self.assertIn("before every step", application)
        self.assertIn("at commit", publisher)

    @staticmethod
    def approve(terms, *, approver="admin", requester="user", authority=True,
                authenticated=True, requester_shown=True):
        if not (authority and authenticated):
            raise PermissionError
        if approver != requester and not requester_shown:
            raise PermissionError
        return {"terms": dict(terms), "expires": 100, "revoked": False, "authority": True}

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

    def steps(self, change_before, change, approver="admin"):
        # The application rechecks its approval before each step.
        approval, reached = self.approve(self.TERMS, approver=approver), []
        for step in ("par", "redeem", "poll", "install"):
            if step == change_before:
                approval.update(change)
            if not self.valid(approval, self.TERMS, now=10):
                break
            reached.append(step)
        return reached

    def test_application_rechecks_before_every_step(self):
        steps = ["par", "redeem", "poll", "install"]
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

    def test_missing_proof_error_depends_on_the_grant(self):
        # Check the definitions in the draft, not just the modeled responses.
        for anchor, expected in (("par-error", "invalid_dpop_proof"),
                                 ("token-error", "invalid_dpop_proof"),
                                 ("assertion-error", "invalid_grant")):
            with self.subTest(section=anchor):
                definitions = re.findall(r"^`(\w+)`\n: (.*?)(?=\n\n)",
                                         section(anchor), re.M | re.S)
                errors = [code for code, body in definitions
                          if "DPoP proof is missing" in " ".join(body.split())]
                self.assertEqual(errors, [expected])

    def test_failed_recheck_or_commit_consumes_code(self):
        for failure, error in (("recheck", "invalid_grant"), ("commit", "HTTP 5xx")):
            with self.subTest(failure=failure):
                code = {"consumed": False}
                self.assertEqual(self.redeem(code, **{failure: False}), error)
                self.assertEqual(self.redeem(code), "invalid_grant")


class Installation(unittest.TestCase):
    """Read the actual draft examples. Assume OAuth and service validation."""

    def setUp(self):
        self.oidc, self.result = oidc_examples()
        self.identity = self.common(self.oidc, self.result)
        self.assertIn("permits installation without confirmation", " ".join(OIDC.split()))

    @staticmethod
    def common(details, result):
        # The approved type and both qualified tenant identifiers.
        return {"type": details[0]["type"], **{k: result[k] for k in Tenants.__annotations__}}

    def test_response_for_another_service_is_refused(self):
        # The five common members differ only in type.
        workload, result, _ = examples(WORKLOAD)
        other = dict(result, type=self.oidc[0]["type"])
        with self.assertRaises(PermissionError):
            self.install(workload, self.common(workload, result), lambda: other,
                         lambda _: True)

    @staticmethod
    def install(details, expected, read, confirm, *, expired=False, local_checks=True):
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
        result = self.install(self.oidc, self.identity, lambda: next(reads), self.fail)
        self.assertEqual(result, self.result)
        with self.assertRaises(PermissionError):
            self.install(self.oidc, self.identity, lambda: self.result, self.fail,
                         local_checks=False)
        for field in self.identity:
            with self.subTest(field=field), self.assertRaises(PermissionError):
                changed = dict(self.result, **{field: "other"})
                self.install(self.oidc, self.identity, lambda: changed, self.fail)

    def test_queued_oidc_uses_original_expiry_and_rechecks_approval(self):
        # The window comes from the token response, not from a fixed lifetime.
        for expires_in, elapsed, valid, after in [
                (300, 299, True, []), (300, 300, True, ["confirm"]),
                (60, 59, True, []), (60, 60, True, ["confirm"]), (60, 30, False, [])]:
            events = []
            expired = elapsed >= expires_in
            def finish():
                return self.install(self.oidc, self.identity,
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
            self.install(self.oidc, self.identity, lambda: self.result,
                         lambda _: False, expired=True)

    def test_identity_only_profile_without_permission_requires_confirmation(self):
        # An illustrative profile with exactly the same result as OIDC.
        details = [dict(self.oidc[0], type="https://example.org/other-service")]
        events = []
        result = dict(self.result, type=details[0]["type"])
        self.install(details, self.common(details, result),
                     lambda: events.append("GET") or result,
                     lambda _: events.append("confirm") or True)
        self.assertEqual(events, ["GET", "confirm"])

    def test_extra_oidc_result_member_fails_before_confirmation(self):
        with self.assertRaises(PermissionError):
            self.install(self.oidc, self.identity, lambda: dict(self.result, extra=True),
                         self.fail)

    def test_new_configuration_requires_confirmation_and_one_read(self):
        for example in (SAML, SCIM, WORKLOAD):
            details, result, *_ = examples(example)
            expected = self.common(details, result)
            with self.subTest(type=details[0]["type"]):
                events = []
                self.install(details, expected, lambda: events.append("GET") or result,
                             lambda _: events.append("confirm") or True)
                self.assertEqual(events, ["GET", "confirm"])
                with self.assertRaises(PermissionError):
                    self.install(details, expected, lambda: result, lambda _: False)

    def test_late_confirmation_does_not_restart_setup(self):
        for example in (SAML, SCIM, WORKLOAD):
            details, result, *_ = examples(example)
            expected = self.common(details, result)
            with self.subTest(type=details[0]["type"]):
                events = []
                read = lambda: events.append("GET") or result
                confirm = lambda _: events.append("confirm") or True
                self.assertEqual(self.install(details, expected, read, confirm,
                                              expired=True), result)
                self.assertEqual(events, ["GET", "confirm"])
                with self.assertRaises(PermissionError):  # The approval expired.
                    self.install(details, expected, read, confirm, expired=True,
                                 local_checks=False)


class ConnectionAssertions(unittest.TestCase):
    """Decide whether to issue a token. Signatures are modeled by key names."""

    ENDPOINT = "https://as.payroll.example/tenant-configuration"
    USERS = "https://payroll.example/users"
    NOW, SKEW = 1000, 30
    OTHER = "https://example.org/connections/devices"  # An illustrative service.

    def setUp(self):
        (self.detail,), result = examples(SCIM)
        self.issuer, self.base = result["issuer"], result["scim_base_uri"]
        self.connection = dict(detail=self.detail, active=True, resources=(self.base,))
        self.connections = [self.connection]
        self.permitted = {("A17", self.detail["type"])}
        self.seen = set()
        self.app = self.claims(PROVISIONER, "A17", self.issuer, "P42")

    def claims(self, iss, tenant, aud, aud_tenant):
        return dict(iss=iss, sub=tenant, tenant=tenant,
                    aud=aud, aud_tenant=aud_tenant, resource=self.base,
                    iat=1000, exp=1300, jti="1", jkt="caller-key")

    def issue(self, claims, *, key="client-key", proof="caller-key", valid_proof=True,
              typ="oauth-tenant-connection+jwt", resource=None):
        """Return the token's restrictions, or the error code.

        The application repeats the signed resource unless a test sets the parameter
        to another value or to a list of values.
        """
        if resource is None:
            resource = claims["resource"]
        values = resource if isinstance(resource, list) else [resource]
        # A parameter without a value is treated as omitted.
        if len(values) != 1 or values[0] == "":
            return "invalid_request"
        resource, = values
        if proof is not None and not valid_proof:
            return "invalid_dpop_proof"
        # The signed claims select the connection.
        matches = [item for item in self.connections
                   if item["active"]
                   and (claims["iss"], claims["tenant"], claims["aud_tenant"])
                   == (item.get("client", PROVISIONER), item["detail"]["aud_tenant"],
                       item["detail"]["tenant"])
                   and claims["resource"] in item["resources"]]
        if len(matches) != 1:
            return "invalid_grant"
        connection, = matches
        detail = connection["detail"]
        tenant = detail["aud_tenant"]
        if (typ != "oauth-tenant-connection+jwt"
                or key != "client-key"
                or claims["sub"] != claims["tenant"]
                or claims["sub"] == claims["iss"] or claims["aud"] != self.issuer
                or not isinstance(claims.get("resource"), str)
                or claims["jkt"] != proof
                or claims["iat"] > self.NOW + self.SKEW
                or claims["exp"] <= self.NOW - self.SKEW
                or not 0 < claims["exp"] - claims["iat"] <= 300):
            return "invalid_grant"
        if (tenant, detail["type"]) not in self.permitted:
            return "invalid_grant"
        if resource != claims["resource"]:
            return "invalid_target"
        if (claims["iss"], claims["jti"]) in self.seen:
            return "invalid_grant"
        self.seen.add((claims["iss"], claims["jti"]))
        return resource, claims["iss"], detail["type"], proof

    def test_application_can_call(self):
        self.assertEqual(self.issue(self.app),
                         (self.base, PROVISIONER, self.detail["type"], "caller-key"))

    def test_lost_response_is_recovered_with_a_new_assertion(self):
        self.assertNotIsInstance(self.issue(self.app), str)  # The response is lost.
        self.assertEqual(self.issue(self.app), "invalid_grant")
        self.assertNotIsInstance(self.issue(dict(self.app, jti="2")), str)

    def test_each_changed_claim_is_rejected(self):
        for change in ({"iss": self.issuer}, {"sub": "P99"}, {"tenant": "P42"},
                       {"sub": "P99", "tenant": "P99"}, {"aud": "https://other.example"},
                       {"aud_tenant": "P99"}, {"exp": 1301},
                       {"iat": 1031, "exp": 1300}, {"iat": 700, "exp": 970},
                       {"iat": 1000, "exp": 1000}, {"jkt": "other-key"}):
            with self.subTest(change=change):
                self.assertEqual(self.issue(dict(self.app, **change)),
                                 "invalid_grant")

    @staticmethod
    def usable(client_id, detail):
        """Check at setup that every identifier can appear in an assertion."""
        values = client_id, detail["aud_tenant"]
        uri = r"[A-Za-z][A-Za-z0-9+.-]*:(?:[\w.~:/?#\[\]@!$&'()*+,;=-]|%[0-9A-Fa-f]{2})*"
        return (all(":" not in v or re.fullmatch(uri, v, re.ASCII)
                    for v in values)
                and detail["aud_tenant"] != client_id)

    def test_setup_rejects_identifiers_an_assertion_cannot_carry(self):
        self.assertTrue(self.usable(PROVISIONER, self.detail))
        for change in ({"aud_tenant": PROVISIONER}, {"aud_tenant": "1:P42"},
                       {"aud_tenant": "eu_west:P42"}, {"aud_tenant": "org:bad%XX"},
                       {"aud_tenant": "P 42:x"}):
            with self.subTest(change=change):
                self.assertFalse(self.usable(PROVISIONER, dict(self.detail, **change)))
        for tenant in ("org:P42", "org:a%20b", "bad%XX"):  # The last has no colon.
            with self.subTest(tenant=tenant):
                self.assertTrue(self.usable(PROVISIONER, dict(self.detail, aud_tenant=tenant)))
        self.assertFalse(self.usable("client 1:x", self.detail))

    def test_tenant_matching_the_client_identifier_is_rejected(self):
        # These claims could pass as a client assertion.
        self.connection["detail"] = dict(self.detail, aud_tenant=PROVISIONER)
        self.permitted.add((PROVISIONER, self.detail["type"]))
        claims = dict(self.app, sub=PROVISIONER, tenant=PROVISIONER)
        self.assertEqual(self.issue(claims), "invalid_grant")

    def test_setup_direction_is_rejected(self):
        # The values exactly as they appear in the authorization details.
        wrong = dict(self.app, sub="P42", tenant="P42", aud_tenant="A17")
        self.assertEqual(self.issue(wrong), "invalid_grant")

    def test_other_jwt_or_key_is_rejected(self):
        self.assertEqual(self.issue(self.app, typ="JWT"), "invalid_grant")
        self.assertEqual(self.issue(self.app, key="publisher-key"),
                         "invalid_grant")

    def test_one_connection_gives_no_access_to_another(self):
        # Both services are active for the same client, tenants, issuer, and keys.
        other = dict(self.detail, type=self.OTHER)
        self.connections.append(dict(detail=other, active=True, resources=(self.USERS,)))
        self.permitted.add(("A17", other["type"]))
        for detail, resource in ((self.detail, self.base), (other, self.USERS)):
            claims = dict(self.app, resource=resource, jti=resource)
            self.assertEqual(self.issue(claims)[2], detail["type"])
        self.connections.pop()
        self.assertEqual(self.issue(dict(claims, jti="2")), "invalid_grant")

    @staticmethod
    def may_use(used, resource, service):
        """Decide whether a connection of this type can add the resource.

        The publisher keeps the type of each identifier after removal.
        """
        return used.setdefault(resource, service) == service

    def test_resource_never_moves_to_another_service(self):
        first, second = self.detail["type"], self.OTHER
        used = {}
        self.assertTrue(self.may_use(used, self.USERS, first))
        self.connection["resources"] = (self.base, self.USERS)
        signed = dict(self.app, resource=self.USERS)
        self.connections.clear()  # Removed. The signed assertion has not expired.
        new = dict(detail=dict(self.detail, type=second), active=True, resources=(self.USERS,))
        self.permitted.add(("A17", second))
        self.assertFalse(self.may_use(used, self.USERS, second))
        self.assertEqual(self.issue(signed), "invalid_grant")
        # Without the rule, the assertion would select the other service.
        self.connections.append(new)
        self.assertEqual(self.issue(signed)[2], second)
        # The same service can be set up again or serve other tenants.
        self.assertTrue(self.may_use(used, self.USERS, first))
        self.assertTrue(self.may_use(used, "https://payroll.example/groups", second))

    def test_resource_shared_by_two_connections_is_rejected(self):
        other = dict(self.detail, type=self.OTHER)
        self.connection["resources"] = (self.base, self.USERS)
        self.connections.append(dict(detail=other, active=True, resources=(self.USERS,)))
        self.permitted.add(("A17", other["type"]))
        shared = dict(self.app, resource=self.USERS)
        self.assertEqual(self.issue(shared), "invalid_grant")
        self.assertNotIsInstance(self.issue(self.app), str)  # Not shared, so it still works.
        self.connections[1]["active"] = False
        self.assertEqual(self.issue(dict(shared, jti="2"))[0], self.USERS)

    def test_services_at_one_url_use_different_identifiers(self):
        other = dict(self.detail, type=self.OTHER)
        identifier = "urn:example:devices"  # Accessed at the same URL as USERS.
        self.connection["resources"] = (self.base, self.USERS)
        self.connections.append(dict(detail=other, active=True, resources=(identifier,)))
        self.permitted.add(("A17", other["type"]))
        for resource, service in ((self.USERS, self.detail["type"]),
                                  (identifier, other["type"])):
            with self.subTest(resource=resource):
                result = self.issue(dict(self.app, resource=resource, jti=resource))
                self.assertEqual((result[0], result[2]), (resource, service))

    def test_assertion_never_selects_the_connection_of_another_client(self):
        detail = dict(self.detail, type=self.OTHER)
        other = dict(detail=detail, active=True, client="https://other.example/client",
                     resources=(self.USERS,))
        self.permitted.add(("A17", detail["type"]))
        self.connections.append(other)
        self.assertEqual(self.issue(dict(self.app, resource=self.USERS)),
                         "invalid_grant")
        # Each client gets a token for itself and its own connection.
        for client, service, resource in (
                (PROVISIONER, self.detail["type"], self.base),
                (other["client"], detail["type"], self.USERS)):
            with self.subTest(client=client):
                result = self.issue(dict(self.app, iss=client, resource=resource))
                self.assertEqual(result[1:3], (client, service))

    def test_services_without_resources_accept_no_assertion(self):
        for example in (SAML, WORKLOAD):
            details, result, *_ = examples(example)
            self.check_no_access(details, result)
        self.check_no_access(*oidc_examples())

    def check_no_access(self, details, result):
        detail, = details
        self.issuer, self.seen = result["issuer"], set()
        self.connections = [dict(detail=detail, active=True, client=CLIENT, resources=())]
        self.permitted = {(detail["aud_tenant"], detail["type"])}
        claims = self.claims(CLIENT, detail["aud_tenant"], self.issuer, detail["tenant"])
        for resource in (detail["type"], self.issuer + "/tenant-configuration", self.base):
            with self.subTest(service=detail["type"], resource=resource):
                self.assertEqual(self.issue(dict(claims, resource=resource)), "invalid_grant")
        # The connection is otherwise usable. Only the missing resource matters.
        self.connections[0]["resources"] = (self.base,)
        self.assertNotIsInstance(self.issue(claims), str)

    @staticmethod
    def accept_details(recorded, returned):
        """Check the array in a token response against the application's record."""
        return all(returned[name] == recorded[name]
                   for name in ("type", "tenant", "aud_tenant"))

    def test_response_details_identify_the_connection(self):
        # An illustrative service with a value that an update can change.
        recorded = dict(self.detail, type="https://example.org/service", uri="old")
        self.assertTrue(self.accept_details(recorded, dict(recorded, uri="new")))
        for name in ("type", "tenant", "aud_tenant"):
            with self.subTest(name=name):
                self.assertFalse(self.accept_details(recorded, dict(recorded, **{name: "other"})))

    def test_signed_resource_limits_the_request(self):
        self.connection["resources"] = (self.base, self.USERS)
        # The redeeming component cannot replace the resource the signer chose.
        self.assertEqual(self.issue(dict(self.app, resource=self.USERS),
                                    resource=self.base), "invalid_target")
        self.assertEqual(self.issue(self.app, resource=self.USERS), "invalid_target")
        self.assertEqual(self.issue(self.app, resource=self.base + "/"),
                         "invalid_target")
        for values in ([self.base, self.base], [self.base, self.USERS], [], [""], ""):
            with self.subTest(values=values):
                self.assertEqual(self.issue(self.app, resource=values),
                                 "invalid_request")
        # Signing a resource does not give access to it. No value gives access to the
        # configuration.
        for value in ("https://payroll.example/other", self.ENDPOINT, self.detail["type"]):
            with self.subTest(value=value):
                self.assertEqual(self.issue(dict(self.app, resource=value)),
                                 "invalid_grant")
        for value in (None, [self.base], [self.base, self.USERS]):
            with self.subTest(value=value):
                self.assertEqual(self.issue(dict(self.app, resource=value),
                                            resource=self.base), "invalid_grant")
        # A token for one resource is not valid at the other.
        self.assertEqual(self.issue(self.app)[0], self.base)
        self.assertEqual(self.issue(dict(self.app, resource=self.USERS, jti="2"))[0],
                         self.USERS)

    def test_disabled_connection_or_withdrawn_permission(self):
        self.permitted.clear()
        self.assertEqual(self.issue(self.app), "invalid_grant")
        self.permitted.add(("A17", self.detail["type"]))
        self.connection["active"] = False
        self.assertEqual(self.issue(self.app), "invalid_grant")

    def test_assertion_uses_the_current_connection(self):
        used = dict(self.app, jti="used")
        self.assertNotIsInstance(self.issue(used), str)
        self.connections.clear()
        self.assertEqual(self.issue(self.app), "invalid_grant")
        self.connections.append(dict(self.connection))  # Set up again.
        self.assertNotIsInstance(self.issue(self.app), str)
        # An update moved the base URI. The current record decides.
        self.connections[0]["resources"] = ("https://payroll.example/scim/v3/P42",)
        self.assertEqual(self.issue(dict(self.app, jti="2")), "invalid_grant")
        self.assertEqual(self.issue(used), "invalid_grant")

    def test_replay_and_failed_requests(self):
        self.assertEqual(self.issue(self.app, proof=None), "invalid_grant")
        self.assertEqual(self.issue(self.app, valid_proof=False), "invalid_dpop_proof")
        self.assertEqual(self.issue(self.app, proof="thief-key"),
                         "invalid_grant")
        self.assertNotIsInstance(self.issue(self.app), str)
        self.assertEqual(self.issue(self.app), "invalid_grant")


class SingleSignOn(unittest.TestCase):
    """An SSO configuration is any configuration that enables SSO between the pair."""

    @staticmethod
    def may_set_up(configs, peer, terms):
        # Only an SSO configuration this profile committed with identical terms is reused.
        return all(config == (peer, terms, "profile")
                   for config in configs if config[0] == peer)

    def test_existing_configuration_blocks_either_protocol(self):
        terms = ("saml", "https://payroll.example/sp/P42")
        committed = ("A17", terms, "profile")
        self.assertTrue(self.may_set_up([], "A17", ("oidc",)))
        self.assertFalse(self.may_set_up([committed], "A17", ("oidc",)))
        other = ("saml", "https://payroll.example/sp/2")
        self.assertFalse(self.may_set_up([committed], "A17", other))
        self.assertTrue(self.may_set_up([committed], "A66", ("oidc",)))
        self.assertTrue(self.may_set_up([committed], "A17", terms))

    def test_retry_repeats_the_oidc_authorization_details(self):
        (detail,), _ = oidc_examples()
        committed = ("A17", ("oidc", detail), "profile")
        self.assertTrue(self.may_set_up([committed], "A17", ("oidc", dict(detail))))

    def test_configuration_using_another_protocol_blocks_setup(self):
        other = ("A17", ("another protocol",), "manual")
        for method in ("saml", "oidc"):
            self.assertFalse(self.may_set_up([other], "A17", (method,)))
            self.assertTrue(self.may_set_up([other], "A66", (method,)))

    def test_disabled_configuration_blocks_both_methods(self):
        disabled = ("A17", ("saml",), "disabled")
        for method in ("saml", "oidc"):
            self.assertFalse(self.may_set_up([disabled], "A17", (method,)))

    def test_manual_configuration_is_never_adopted(self):
        manual = ("A17", ("saml", "https://payroll.example/sp/P42"), "manual")
        self.assertFalse(self.may_set_up([manual], "A17", manual[1]))
        self.assertFalse(self.may_set_up([manual], "A17", ("oidc",)))


class CompetingSetups(unittest.TestCase):
    """Both providers run. The publisher commits only while handling a request."""

    def setUp(self):
        self.installed = {}  # Application tenant -> [method, state]
        self.pending = {}  # Setup name -> (application tenant, method)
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

    # Every setup uses issuer login.example, publisher tenant A17 and one client,
    # so any two of them compete.
    def start(self, name, aud_tenant, method):
        self.pending = {k: v for k, v in self.pending.items()
                        if not isinstance(v, int) or self.now <= v}
        if self.installed or self.pending:
            return False
        self.pending[name] = (aud_tenant, method)
        return True

    def redeem(self, name):
        # The application rechecks before it sends the request.
        if not isinstance(self.pending.get(name), tuple) or self.installed:
            return False
        aud_tenant, method = self.pending[name]
        self.publisher[aud_tenant] = method
        return True

    def install(self, name):
        aud_tenant, method = self.pending.pop(name)
        self.installed[aud_tenant] = [method, "active"]

    def discard(self, name, *, safe_after=None):
        # A discarded setup is never installed, but can still block others.
        if safe_after is not None:
            self.pending[name] = safe_after
        else:
            del self.pending[name]

    def agree(self):
        active = {t: m for t, (m, state) in self.installed.items() if state == "active"}
        return active == self.publisher

    def test_deferred_setup_cannot_outlive_another_tenants_configuration(self):
        self.assertTrue(self.start("deferred", "P99", "oidc"))
        self.assertFalse(self.start("other", "P42", "oidc"))
        # After P99 is discarded, P42 completes. The publisher then removes it.
        self.discard("deferred")
        self.assertTrue(self.start("other", "P42", "oidc"))
        self.assertTrue(self.redeem("other"))
        self.install("other")
        self.installed["P42"][1] = "disabled"
        del self.publisher["P42"]
        self.assertFalse(self.redeem("deferred"))
        self.assertFalse(self.start("again", "P99", "oidc"))
        # Re-enabling P42 does not make sign-in work through P99.
        self.installed["P42"][1] = "active"
        self.assertEqual(self.publisher, {})

    def test_setup_awaiting_confirmation_blocks_the_other_method(self):
        self.assertTrue(self.start("first", "P42", "saml"))
        self.assertTrue(self.redeem("first"))
        self.assertFalse(self.start("second", "P42", "oidc"))
        self.install("first")
        self.assertFalse(self.redeem("second"))
        self.assertTrue(self.agree())

    def test_configuration_created_while_a_setup_is_pending(self):
        self.assertTrue(self.start("deferred", "P42", "oidc"))
        self.installed["P42"] = ["saml", "active"]  # Created manually.
        self.assertFalse(self.redeem("deferred"))
        self.assertEqual(self.publisher, {})

    def test_setup_with_an_unknown_outcome_stays_pending(self):
        self.start("first", "P42", "saml")
        # The publisher issued the code at 0. The application received it at 5.
        self.discard("first", safe_after=self.safe_after(5))
        self.assertFalse(self.redeem("first"))
        for self.now, started in ((600, False), (605, False), (606, True)):
            with self.subTest(now=self.now):
                self.assertEqual(self.start("second", "P42", "oidc"), started)
                self.assertFalse(started and self.may_commit(self.now, issued=0))

    def test_lost_response_that_might_have_been_deferred(self):
        self.assertIn("The 600 seconds from receipt of the authorization code are then "
                      "sufficient, because the publisher commits a deferred setup only "
                      "while processing a poll, which requires the deferral code",
                      " ".join(section("commit-deadlines").split()))
        self.assertIn("It commits only while processing a polling request",
                      " ".join(section("polling").split()))

        def can_commit(now, *, deferred, poll_code_known):
            return poll_code_known if deferred else self.may_commit(now, issued=0)
        after = self.safe_after(5) + 1
        for deferred in (False, True):
            with self.subTest(deferred=deferred):
                self.assertFalse(can_commit(after, deferred=deferred,
                                            poll_code_known=False))

    def test_expired_token_needs_the_setup_to_be_discarded(self):
        self.assertTrue(self.start("first", "P42", "saml"))
        self.assertTrue(self.redeem("first"))  # The application received the token.
        self.now = 301  # The token expired before the configuration was read.
        self.assertFalse(self.start("second", "P42", "saml"))
        # The publisher has already committed, so there is nothing to wait for.
        self.discard("first")
        self.assertTrue(self.start("second", "P42", "saml"))
        self.assertTrue(self.redeem("second"))
        self.install("second")
        self.assertTrue(self.agree())

    def test_canceling_the_deferral_code_ends_the_wait(self):
        self.start("first", "P42", "saml")
        self.discard("first", safe_after=self.safe_after(5, lifetime=259200))
        self.assertFalse(self.start("second", "P42", "oidc"))
        self.discard("first")  # The deferral code was canceled.
        self.assertTrue(self.start("second", "P42", "oidc"))

    def test_publisher_checks_the_deadline_at_commit(self):
        # The request is accepted at 599, but the rechecks finish at 601.
        self.assertTrue(self.may_commit(599, issued=0))
        self.assertFalse(self.may_commit(601, issued=0))


class UpdateConnection(unittest.TestCase):
    """Each provider compares a setup with its own record, at approval and at commit."""

    FIXED = dict(type="saml", client=CLIENT, sp_entity_id="sp", idp_entity_id="idp")
    OLD = dict(FIXED, acs_locations=("acs/A",), sp_metadata_uri="md/1")
    NEW = dict(OLD, acs_locations=("acs/A", "acs/B"))
    # Changes that need no new authorization.
    DISREGARDED = {"keys", "idp_sso_location", "redirect_uris"}

    @classmethod
    def setUpClass(cls):
        rows = re.findall(r"^\| ([^|]+) \| ([^|]+) \|$", section("update"), re.M)
        cls.mutable = {service: set(re.findall(r"`(\w+)`", values)) for service, values in rows}

    def decide(self, record, new, *, service="SAML 2.0", active=True, from_setup=True):
        if record is None:
            return "new"
        if not (active and from_setup):
            return "reject"
        changed = {k for k in record.keys() | new.keys() if record.get(k) != new.get(k)}
        changed -= self.DISREGARDED
        if not changed:
            return "identical"
        return "update" if changed <= self.mutable[service] else "reject"

    def commit(self, approved, current, new):
        # Each argument but `new` is a local (revision, record). The provider keeps
        # the revision that the administrator saw. It is never sent to the peer.
        revision, record = current
        if record == new:
            return current
        if approved[0] != revision or self.decide(record, new) == "reject":
            raise PermissionError
        return revision + 1, new

    def may_send(self, approved, current, new):
        """The application checks its record atomically with the pending setup."""
        try:
            self.commit(approved, current, new)
        except PermissionError:
            return False
        return True

    def refresh(self, current, **changes):
        # Permitted metadata changes do not count as a new revision.
        self.assertLessEqual(changes.keys(), self.DISREGARDED)
        revision, record = current
        return revision, dict(record, **changes)

    def test_key_rotation_after_approval_does_not_stop_the_request(self):
        approved = (1, self.OLD)
        current = self.refresh(approved, keys="k2")
        new = dict(self.NEW, keys="k2")
        self.assertTrue(self.may_send(approved, current, new))
        self.assertEqual(self.commit(approved, current, new)[1], new)
        # A later update still invalidates the approval.
        updated = self.commit(current, current, dict(current[1], acs_locations=("acs/C",)))
        self.assertFalse(self.may_send(approved, updated, new))

    def test_only_listed_values_can_change(self):
        self.assertEqual(self.decide(self.OLD, self.NEW), "update")
        self.assertEqual(self.decide(self.OLD, dict(self.OLD)), "identical")
        for change in (dict(type="oidc"), dict(client="other"), dict(sp_entity_id="sp2"),
                       dict(idp_entity_id="idp2")):
            with self.subTest(change=change):
                self.assertEqual(self.decide(self.OLD, dict(self.NEW, **change)), "reject")
        scim = dict(type="scim", client=CLIENT, scim_base_uri="scim/1")
        self.assertEqual(self.decide(scim, dict(scim, scim_base_uri="scim/2"),
                                     service="User provisioning"), "update")
        self.assertEqual(self.mutable["Workload"], set())

    def test_update_can_include_permitted_metadata_changes(self):
        rotated = dict(keys="k2", idp_sso_location="sso/2", redirect_uris=("callback/2",))
        self.assertEqual(self.decide(self.OLD, dict(self.OLD, **rotated)), "identical")
        self.assertEqual(self.decide(self.OLD, dict(self.NEW, **rotated)), "update")
        self.assertEqual(self.decide(self.OLD, dict(self.NEW, idp_entity_id="idp2",
                                                    **rotated)), "reject")

    def test_publisher_detects_a_change_that_the_request_does_not_show(self):
        # The authorization details are the same. Only the metadata differs.
        def determine(listed, attributed=("acs/A", "acs/B")):
            return dict(self.OLD, acs_locations=tuple(a for a in listed if a in attributed))
        for listed, result in ((("acs/A",), "identical"), (("acs/A", "acs/B"), "update"),
                               (("acs/A", "acs/other-tenant"), "identical")):
            with self.subTest(listed=listed):
                self.assertEqual(self.decide(self.OLD, determine(listed)), result)

    def test_reordered_metadata_keeps_the_registered_order(self):
        def determine(listed, registered):
            same = set(listed) == set(registered)
            return dict(self.NEW, acs_locations=registered if same else listed)
        registered = self.NEW["acs_locations"]
        reordered = determine(registered[::-1], registered)
        self.assertEqual(self.decide(self.NEW, reordered), "identical")
        self.assertEqual(self.decide(self.NEW, determine(("acs/C",), registered)), "update")

    def test_intervening_update_stops_the_request(self):
        # Administrator A approves revision 1. B's update completes before A's PAR.
        approved = (1, self.OLD)
        current = self.commit(approved, approved, self.NEW)
        third = dict(self.OLD, acs_locations=("acs/C",))
        self.assertTrue(self.may_send(approved, approved, third))
        self.assertFalse(self.may_send(approved, current, third))
        # Restored values do not make the earlier approval usable.
        self.assertFalse(self.may_send(approved, self.commit(current, current, self.OLD),
                                       third))

    def test_disabled_and_manual_configurations_cannot_be_updated(self):
        for state in (dict(active=False), dict(from_setup=False)):
            with self.subTest(state=state):
                self.assertEqual(self.decide(self.OLD, self.NEW, **state), "reject")

    def test_late_commit_cannot_overwrite_a_newer_update(self):
        older = dict(self.OLD, acs_locations=("acs/C",))
        first = (1, self.OLD)
        current = self.commit(first, first, self.NEW)
        with self.assertRaises(PermissionError):
            self.commit(first, current, older)
        with self.assertRaises(PermissionError):  # Approved as a new connection.
            self.commit((0, None), current, older)
        with self.assertRaises(PermissionError):  # Approved as an identical retry.
            self.commit(first, current, self.OLD)
        self.assertEqual(self.commit(first, current, self.NEW), current)

    def test_restored_values_do_not_revive_an_old_approval(self):
        first = (1, self.OLD)
        second = self.commit(first, first, self.NEW)
        third = self.commit(second, second, self.OLD)
        self.assertEqual(third[1], first[1])
        with self.assertRaises(PermissionError):
            self.commit(first, third, dict(self.OLD, acs_locations=("acs/C",)))
        self.assertEqual(self.commit(third, third, self.NEW)[1], self.NEW)

    def test_identical_retry_does_not_stop_an_earlier_update(self):
        # An identical retry changes nothing, so the revision check cannot reject
        # the earlier update. Only running setups one at a time prevents this.
        first = (1, self.OLD)
        after_retry = self.commit(first, first, self.OLD)
        self.assertEqual(self.commit(first, after_retry, self.NEW)[1], self.NEW)
        # The application waits until the publisher can no longer commit the update.
        setups = CompetingSetups()
        setups.setUp()
        self.assertTrue(setups.start("update", "P42", "saml"))
        setups.discard("update", safe_after=setups.safe_after(5))
        for setups.now, started in ((60, False), (605, False), (606, True)):
            with self.subTest(now=setups.now):
                self.assertEqual(setups.start("retry", "P42", "saml"), started)
                self.assertFalse(started and setups.may_commit(setups.now, issued=0))

    def test_publisher_only_update_can_be_finished_or_changed(self):
        # The publisher has the new values and the application the old ones.
        self.assertEqual(self.decide(self.NEW, self.NEW), "identical")
        self.assertEqual(self.decide(self.OLD, self.NEW), "update")
        further = dict(self.OLD, acs_locations=("acs/D",))
        self.assertEqual({self.decide(r, further) for r in (self.OLD, self.NEW)}, {"update"})


class UninstalledSSO(unittest.TestCase):
    """A publisher-only record still blocks a change of method, entity or client."""

    @staticmethod
    def may_start(existing, new):
        return (existing is None or
                (existing["active"] and existing["from_setup"] and existing == new))

    def test_changes_that_an_update_cannot_make_require_removal(self):
        old = dict(active=True, from_setup=True, method="saml", client=CLIENT, entity="sp/1")
        self.assertTrue(self.may_start(old, old.copy()))
        for change in (dict(method="oidc"), dict(entity="sp/2"), dict(client="other")):
            new = dict(old, **change)
            self.assertFalse(self.may_start(old, new))
            self.assertTrue(self.may_start(None, new))  # After explicit removal.

    def test_manual_or_disabled_configuration_blocks_even_matching_terms(self):
        for changes in (dict(active=False, from_setup=True), dict(active=True, from_setup=False)):
            old = dict(method="saml", **changes)
            self.assertFalse(self.may_start(old, old.copy()))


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
        if config is None or key not in config["keys"]:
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


class ReenableSso(unittest.TestCase):
    """The same disabled configuration returns with its bindings after fresh checks."""

    CHECKS = ("established_here", "authenticated", "authorized", "decided", "evidence",
              "independent_contact", "client_permitted", "unchanged", "no_conflict")

    def setUp(self):
        self.config = {"state": "active", "bindings": {"alice": "account-7"},
                       "tokens": {"t1"}}

    def disable(self):
        self.config.update(state="disabled", tokens=set())

    def reenable(self, **failed):
        checks = {**dict.fromkeys(self.CHECKS, True), **failed}
        if self.config["state"] != "disabled" or not all(checks.values()):
            raise PermissionError
        self.config["state"] = "active"

    def sign_in(self, subject, *, peer_active=True):
        # Each provider needs its own active configuration.
        if self.config["state"] != "active" or not peer_active:
            return None
        return self.config["bindings"].get(subject)

    def test_bindings_return_with_the_same_configuration(self):
        self.disable()
        self.assertIsNone(self.sign_in("alice"))
        self.reenable()
        self.assertEqual(self.sign_in("alice"), "account-7")
        self.assertEqual(self.config["tokens"], set())

    def test_local_disablement_while_sign_in_is_in_progress(self):
        # The peer has already issued a valid assertion or ID Token.
        self.assertIn("MUST refuse sign-in", " ".join(section("sso-disable").split()))
        for state in ("disabled", "removed"):
            with self.subTest(state=state):
                self.config["state"] = "active"
                subject = "alice"
                self.assertIn(subject, self.config["bindings"])
                self.config["state"] = state
                self.assertIsNone(self.sign_in(subject, peer_active=True))

    def test_each_failed_check_leaves_it_disabled(self):
        self.disable()
        for check in self.CHECKS:
            with self.subTest(check=check), self.assertRaises(PermissionError):
                self.reenable(**{check: False})
            self.assertEqual(self.config["state"], "disabled")

    def test_removed_configuration_cannot_be_reenabled(self):
        self.config["state"] = "removed"
        with self.assertRaises(PermissionError):
            self.reenable()

    def test_reenabling_does_not_restore_the_peer(self):
        self.disable()
        self.reenable()
        self.assertIsNone(self.sign_in("alice", peer_active=False))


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


class ReturnedAcsLocations(unittest.TestCase):
    """The application installs only the locations the publisher registered."""

    P42, P42_EU, P99 = (f"https://payroll.example/acs/{name}"
                        for name in ("P42", "P42-eu", "P99"))

    def setUp(self):
        # Metadata shared by two tenants, with the bindings of each location.
        self.metadata = {self.P42: {"HTTP-POST", "HTTP-Artifact"},
                         self.P42_EU: {"HTTP-POST"}, self.P99: {"HTTP-POST"}}
        self.serves = {self.P42: "P42", self.P42_EU: "P42", self.P99: "P99",
                       "https://payroll.example/acs/unlisted": "P42"}

    def install(self, returned, tenant):
        if (not isinstance(returned, list) or not returned
                or len(set(returned)) != len(returned)
                or any("HTTP-POST" not in self.metadata.get(loc, ()) for loc in returned)
                or any(self.serves[loc] != tenant for loc in returned)):
            raise PermissionError
        return returned

    def confirm_and_commit(self, returned, tenant, confirm):
        self.install(returned, tenant)
        confirm()
        # Recheck the assignments locally, without another GET.
        return self.install(returned, tenant)

    def test_assignment_changed_during_confirmation(self):
        self.assertEqual(self.confirm_and_commit([self.P42], "P42", lambda: None), [self.P42])
        with self.assertRaises(PermissionError):
            self.confirm_and_commit([self.P42], "P42",
                                    lambda: self.serves.update({self.P42: "P99"}))
        self.setUp()
        with self.assertRaises(PermissionError):
            self.confirm_and_commit([self.P42], "P42",
                                    lambda: self.metadata.pop(self.P42))

    def destination(self, registered, *, url=None, index=None, default=None,
                    binding="HTTP-POST", default_binding="HTTP-POST"):
        """Return where the identity provider sends an assertion, if anywhere."""
        # Each index selects a location and a binding. Index 4 repeats a location.
        indexed = {1: (self.P42, "HTTP-POST"), 2: (self.P42_EU, "HTTP-POST"),
                   3: (self.P99, "HTTP-POST"), 4: (self.P42, "HTTP-Artifact")}
        # SAML permits the default if the index is missing or invalid.
        location, selected = (url, binding) if url else indexed.get(
            index, (default, default_binding))
        listed = "HTTP-POST" in self.metadata.get(location, ())
        return location if location in registered and selected == "HTTP-POST" and listed \
            else None

    def test_request_cannot_select_another_binding(self):
        registered = self.install([self.P42], "P42")  # The metadata lists both bindings.
        self.assertEqual(self.destination(registered, index=1), self.P42)
        for request in (dict(index=4), dict(url=self.P42, binding="HTTP-Artifact"),
                        dict(default=self.P42, default_binding="HTTP-Artifact")):
            with self.subTest(request=request):
                self.assertIsNone(self.destination(registered, **request))

    def test_binding_removed_during_confirmation(self):
        with self.assertRaises(PermissionError):
            self.confirm_and_commit([self.P42], "P42",
                                    lambda: self.metadata[self.P42].discard("HTTP-POST"))

    def test_identity_provider_sends_only_to_registered_locations(self):
        registered = [self.P42]
        for request in (dict(url=self.P42), dict(index=1), dict(default=self.P42),
                        dict(index=9, default=self.P42)):
            with self.subTest(request=request):
                self.assertEqual(self.destination(registered, **request), self.P42)
        # P99 is another tenant's. P42_EU serves this tenant but is not registered.
        for request in (dict(url=self.P99), dict(index=3), dict(default=self.P99),
                        dict(index=9, default=self.P99), dict(url=self.P42_EU),
                        dict(index=2)):
            with self.subTest(request=request):
                self.assertIsNone(self.destination(registered, **request))

    def test_location_removed_from_the_metadata_receives_nothing(self):
        registered = [self.P42, self.P42_EU]
        del self.metadata[self.P42_EU]
        self.assertIsNone(self.destination(registered, url=self.P42_EU))
        self.assertEqual(self.destination(registered, url=self.P42), self.P42)

    def test_installs_the_returned_subset(self):
        _, result = examples(SAML)
        self.assertEqual(self.install(result["acs_locations"], result["aud_tenant"]),
                         [self.P42])

    def test_location_needs_the_http_post_binding(self):
        self.metadata[self.P42_EU] = {"HTTP-Artifact"}
        self.assertEqual(self.install([self.P42], "P42"), [self.P42])
        with self.assertRaises(PermissionError):
            self.install([self.P42, self.P42_EU], "P42")

    def test_rejects_unusable_locations(self):
        for returned in ([], self.P42, {self.P42: True}, [self.P42, self.P42],
                         [self.P42, self.P99],
                         ["https://payroll.example/acs/unlisted"]):
            with self.subTest(returned=returned), self.assertRaises(PermissionError):
                self.install(returned, "P42")


class WithdrawnKeys(unittest.TestCase):
    """Client and workload keys. Times are in hours since the first retrieval."""

    @classmethod
    def setUpClass(cls):
        cls.text = " ".join(section("key-refresh").split())
        cls.refresh = int(re.search(r"retrieved more than (\d+) hours earlier, the "
                                    r"provider MUST attempt", cls.text).group(1))
        cls.limit = 24 * int(re.search(r"MUST NOT use a copy more than (\d+) days after "
                                       r"retrieving it", cls.text).group(1))

    def test_rules(self):
        for rule in (
                "keys of a client or a workload issuer",
                "including during setup",
                "apply separately to each metadata document and key set",
                "either in a metadata document or from a `jwks_uri`",
                "After a failed attempt, it can use the earlier copy while it waits to try "
                "again.",
                "A failed attempt, including one that returns an invalid key set, does not "
                "extend this period.",
                "If the provider retrieves a metadata document that it does not accept, it "
                "MUST stop using the earlier copy and the keys obtained through it.",
                "the provider MUST stop using keys that the new copy omits",
                "the provider MUST stop using keys from the earlier location",
                "SHOULD also attempt to retrieve the keys again.",
                "The provider MUST limit the frequency of attempts that follow a failed "
                "attempt or a signature that it cannot verify.",
                "the provider MUST NOT accept a signature that depends on it until a "
                "retrieval succeeds",
                "If it did not accept the metadata document, it returns `invalid_client` for "
                "a client and `invalid_grant` for a workload grant.",
                "Otherwise, it responds with HTTP status code 503.",
                "The 7-day limit applies even if every failure is temporary."):
            with self.subTest(rule=rule):
                self.assertIn(rule, self.text)
        for anchor in ("assertion-processing", "workload-validation"):
            self.assertIn("{{key-refresh}} limits how long", section(anchor))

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


class SamlMetadataDuringSetup(unittest.TestCase):
    """Times are in hours. The peer changed its metadata after the cached copy."""

    def test_rules(self):
        text = " ".join(section('saml-validation').split())
        for rule in (
                "For every setup, including a retry or an update, each provider MUST retrieve the peer's metadata again, even if it has an earlier copy that has not expired.",
                'The publisher does so after it receives the pushed authorization request, and the application after it receives the configuration response.',
                'use the latest validated copy. If the provider retrieved that copy more than 24 hours earlier, it MUST retrieve the metadata again before the check.',
        ):
            with self.subTest(rule=rule):
                self.assertIn(rule, text)

    def test_metadata_is_served_without_redirects(self):
        self.assertIn("Each provider MUST serve its metadata at the exact URL that it "
                      "gives the peer, without a redirect",
                      " ".join(section("saml-validation").split()))
        self.assertIn("MUST NOT follow redirects on back-channel requests except for SCIM",
                      " ".join(section("ssrf").split()))

    @staticmethod
    def check_at_commit(started, committed, changed, *, limit=24):
        """Return whether the provider commits, given when a location changed."""
        approved = started >= changed
        latest = committed if committed - started > limit else started
        return approved == (latest >= changed)

    def test_change_during_a_long_setup_stops_it(self):
        self.assertTrue(self.check_at_commit(started=10, committed=11, changed=5))
        self.assertFalse(self.check_at_commit(started=10, committed=60, changed=20))
        # A shorter setup can miss a change. The next refresh then applies.
        self.assertTrue(self.check_at_commit(started=10, committed=34, changed=20))


class DeferralRegistration(unittest.TestCase):
    """Accepting deferral is enough to poll."""

    def test_rules(self):
        text = " ".join(section('deferral-request').split())
        for rule in (
                'A client that includes `completion_mode` does not need to register the grant type used for polling',
                'The server MUST NOT reject a poll because the client registration omits that grant type.',
        ):
            with self.subTest(rule=rule):
                self.assertIn(rule, text)


class LostEntitlement(unittest.TestCase):
    """What a provider does when a fact it verified during setup changes."""

    def test_rules(self):
        text = " ".join(section('disable').split())
        for rule in (
                'A provider MUST disable its service record if it learns from an independently verified source that the two tenants no longer belong to the same customer.',
                "The publisher MUST also disable its record if it learns that the operator withdrew the client's permission for the tenant or service",
                'This document does not require providers to monitor for these changes.',
                'Evidence that expires or can no longer be reused does not by itself require disablement.',
                'As with any disablement, a new setup requires an administrator to lift the prohibition',
        ):
            with self.subTest(rule=rule):
                self.assertIn(rule, text)

    @staticmethod
    def must_disable(role, event, *, verified=True):
        return ((event == "different customers" and verified)
                or (event == "permission withdrawn" and role == "publisher"))

    def test_events(self):
        for role, event, verified, expected in (
                ("application", "different customers", True, True),
                ("publisher", "different customers", True, True),
                ("publisher", "different customers", False, False),
                ("publisher", "permission withdrawn", True, True),
                ("application", "evidence expired", True, False),
                ("publisher", "evidence expired", True, False)):
            with self.subTest(role=role, event=event, verified=verified):
                self.assertEqual(self.must_disable(role, event, verified=verified),
                                 expected)


class TrustedOperatorInformation(unittest.TestCase):
    """The browser and the setup messages are never a source."""

    def test_definition(self):
        text = " ".join(section('terminology').split())
        for rule in (
                'obtained from an authenticated source',
                'The source is independent of the browser and of the requests and responses exchanged during setup.',
        ):
            with self.subTest(rule=rule):
                self.assertIn(rule, text)

    def test_workload_issuer_check_uses_the_term(self):
        self.assertIn("unless it verifies, using trusted operator information and before "
                      "retrieving workload metadata, that the same operator runs both "
                      "issuers", " ".join(section("workload-response").split()))


class IdenticalRetry(unittest.TestCase):
    """A retry matches on verified identifiers and endpoints, not only the request."""

    def setUp(self):
        (detail,), _ = examples(SAML)
        self.record = {"details": detail, "client": CLIENT,
                       "entity_id": detail["sp_entity_id"],
                       "acs": ("https://payroll.example/acs/old",), "keys": ("k1",),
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
        old, = self.record["acs"]
        new = "https://payroll.example/acs/new"
        record = self.record
        for listed, usable, key in [((old, new), {old}, "k2"),
                                    ((new,), set(), "k3"),
                                    ((old, new), {old}, "k4")]:
            with self.subTest(listed=listed, key=key):
                metadata = dict(issuer=record["issuer"], acs=listed, keys=(key,))
                record = self.refresh(record, metadata)
                self.assertEqual(record["keys"], (key,))
                self.assertEqual(record["acs"], (old,))
                self.assertEqual(set(listed).intersection(record["acs"]), usable)
        # Only the approved update registers the new location.
        self.assertFalse(self.identical(record, dict(record, acs=(old, new))))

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
        # The entity identifier and ACS locations stay fixed.
        self.assertFalse(self.identical(self.record, dict(moved, entity_id="other")))
        self.assertFalse(self.identical(self.record, dict(moved, acs=("other",))))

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

    def test_which_values_can_leave_the_origin(self):
        for anchor, rule in (
                ("discovery", "Because the metadata comes from the verified issuer, the "
                 "client needs no other evidence for these values."),
                ("discovery", "The URL MUST have the same origin as the issuer identifier"),
                ("metadata-refresh", "A changed SAML value outside the peer's origin still "
                 "requires independent verification. A changed value in the metadata of a "
                 "verified issuer does not"),
                ("workload-response", "a `jwks_uri`, which can have a different origin"),
                ("tenant-substitution", "including independent verification of values "
                 "outside the peer's origin"),
                ("tenant-substitution", "A shared hostname, or a key in metadata that a "
                 "tenant can edit, does not prove control"),
                ("tenant-substitution", "The one exception is the metadata that a verified issuer "
                 "publishes about itself"),
                ("client", "MUST reject the document if the redirect URIs or `jwks_uri` "
                 "have another origin"),
                ("scim-response", "If `scim_base_uri` and `issuer` have different origins, "
                 "the application MUST reject the response unless it verifies"),
                ("saml-validation", "An entity identifier that is not an HTTPS URL at the "
                 "peer's origin requires an independently trusted federation record or a "
                 "verified mapping."),
                ("saml-refresh", "the application MUST ignore that location")):
            with self.subTest(anchor=anchor, rule=rule):
                self.assertIn(rule, " ".join(section(anchor).split()))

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
        retry = dict(self.record, acs=("https://payroll.example/acs/new",))
        self.assertEqual(retry["details"], self.record["details"])
        self.assertFalse(self.identical(self.record, retry))

    def test_change_between_approval_and_commit(self):
        # Within one transaction, only verified keys can change.
        approved = dict(self.record)
        for change in ({"entity_id": "https://payroll.example/sp/other"},
                       {"acs": ("https://payroll.example/acs/new",)},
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

    ASSERTIONS = {"grant_types_supported": "urn:ietf:params:oauth:grant-type:jwt-pop",
                  "jwt_grant_cnf_methods_supported": "jkt"}
    PRESENT = {
        "publisher": {"authorization_endpoint", "token_endpoint",
                      "pushed_authorization_request_endpoint",
                      "tenant_configuration_endpoint"},
        "OpenID Provider": {"authorization_endpoint", "token_endpoint", "jwks_uri"},
        "workload issuer": {"jwks_uri"},
    }

    @classmethod
    def valid(cls, role, issuer, metadata):
        # No role has to accept connection assertions.
        return metadata.get("issuer") == issuer and cls.PRESENT[role] <= set(metadata)

    @classmethod
    def can_receive_assertions(cls, metadata):
        # A capability. It does not authorize assertions for any connection.
        return all(value in metadata.get(name, ()) for name, value in cls.ASSERTIONS.items())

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

    def test_assertions_need_both_metadata_values(self):
        publisher = fixture("authorization-server-metadata.json")
        self.assertTrue(self.can_receive_assertions(publisher))
        for name in self.ASSERTIONS:
            with self.subTest(name=name):
                without = {k: v for k, v in publisher.items() if k != name}
                self.assertFalse(self.can_receive_assertions(without))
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

    ASYMMETRIC = {"RS256", "PS256", "ES256", "EdDSA"}

    def must_accept_assertion(self, alg, *, setup, registered):
        """The publisher must accept the algorithm that authenticated the client."""
        return alg in self.ASYMMETRIC and alg == setup and alg in registered

    def test_assertion_algorithm_follows_client_authentication(self):
        # The publisher lists all three algorithms. This client uses only PS256.
        for alg, required in (("PS256", True), ("RS256", False), ("ES256", False)):
            with self.subTest(alg=alg):
                self.assertEqual(self.must_accept_assertion(
                    alg, setup="PS256", registered={"PS256"}), required)
        self.assertFalse(self.must_accept_assertion("PS256", setup="PS256",
                                                    registered={"ES256"}))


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
        # It needs current metadata for the ACS locations.
        self.assertIn("apply to every identity provider",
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

    def test_signing_key_stays_listed_while_in_use(self):
        self.assertIn("A provider MUST NOT sign with a key that its current metadata "
                      "omits.", " ".join(section("saml-refresh").split()))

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

        for result in (None, dict(fresh, entity="https://login.example/saml/A66")):
            with self.subTest(result=result):
                self.assertEqual(usable_key(result, 49), "old")
                self.assertIsNone(usable_key(result, 49, encrypt=True))
                self.assertIsNone(usable_key(result, 60))
        self.assertEqual(usable_key(fresh, 60, encrypt=True), "new")

    def test_metadata_expires_within_seven_days(self):
        text = " ".join(section("saml-refresh").split())
        for rule in (
                "The provider MUST treat metadata as expired at the earliest `validUntil` "
                "time that applies to the entity and role",
                "whichever comes first",
                "Neither a retrieval failure nor a validation failure changes the "
                "retrieval time or expiration of the last successfully validated metadata.",
                "Without valid metadata, the provider MUST stop operations that depend on "
                "it until a refresh succeeds.",
                "or sooner if an applicable `cacheDuration` value is shorter",
                "A `cacheDuration` value affects only when to refresh the metadata, not "
                "when it expires"):
            with self.subTest(rule=rule):
                self.assertIn(rule, text)
        limit = 24 * int(re.search(r"or (\d+) days after retrieving it", text).group(1))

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
        self.connection = dict(tenant="P42", state="active")
        other = dict(tenant="P42", state="active")  # Another source of accounts.
        self.users = {("P42", "u1"): dict(source=self.connection),
                      ("P42", "root"): dict(source=self.connection, privileged=True),
                      ("P42", "u2"): dict(source=other),
                      ("P99", "u9"): dict(source=other)}
        self.groups = {"staff": self.connection, "admins": self.connection,
                       "local": other}
        self.privileged_groups = {"admins"}
        self.members = {"admins": {"operators"}}  # operators is nested in admins.
        self.permitted = set()  # Explicit decisions by an administrator.

    def accept(self, base):
        url, issuer = urlsplit(base), urlsplit(self.issuer)
        if url.scheme != "https" or url.username or set("?#") & set(base):
            return False
        if base == self.config:
            return False
        return (url.scheme, url.netloc) == (issuer.scheme, issuer.netloc) or base in self.operated

    def token(self, resource):
        # The publisher decides which resources an assertion can name.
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
            if grants and "privileged" not in self.permitted:
                return 403
            if (self.groups.setdefault(name, connection) is not connection
                    and "other accounts" not in self.permitted):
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
                and "privileged" not in self.permitted):
            return 403
        if account["source"] is not connection and "other accounts" not in self.permitted:
            return 403
        account.update(change)
        return 200

    def bulk(self, connection, operations):
        return [self.operate(connection, *operation) for operation in operations]

    def test_publisher_must_accept_connection_assertions(self):
        metadata = fixture("authorization-server-metadata.json")
        self.assertTrue(MetadataRoles.can_receive_assertions(metadata))
        for name in MetadataRoles.ASSERTIONS:
            with self.subTest(missing=name):
                self.assertFalse(MetadataRoles.can_receive_assertions(
                    {k: v for k, v in metadata.items() if k != name}))

    def test_changes_that_need_explicit_permission(self):
        change = {"active": False}
        operations = [("P42", "Users", "u1", change), ("P42", "Users", "root", change),
                      ("P42", "Users", "u2", change), ("P42", "Groups", "staff", change),
                      ("P42", "Groups", "admins", change), ("P42", "Devices", "d1", change),
                      ("P99", "Users", "u9", change)]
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

    def test_reads_can_include_accounts_from_other_sources(self):
        self.assertIn("Before approval, the publisher MUST tell its administrator whether "
                      "the application will be able to read users and groups that were not "
                      "provisioned through this connection",
                      " ".join(section("scim-approval").split()))
        self.assertIn("The restrictions on accounts and groups from other sources apply to "
                      "changes. Unless the publisher also restricts reads, the application "
                      "can read all users and groups of the tenant.",
                      " ".join(section("scim-operations").split()))

    def test_new_setup_owns_earlier_accounts_only_by_explicit_decision(self):
        operations = [("P42", "Users", "u1", {"active": False}),
                      ("P42", "Groups", "staff", {"members": {"u1"}}),
                      ("P42", "Groups", "local", {"members": {"u1"}}),
                      ("P42", "Users", "root", {"active": False})]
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
                tenant="P42", state="active")
        change = ("P42", "Users", "u1", {"active": False})
        again = set_up_again(self.connection)  # Only the application removed its record.
        self.assertEqual(self.operate(again, *change), 200)
        for record in (dict(self.connection, state="disabled"), None):
            with self.subTest(record=record):
                self.assertEqual(self.operate(set_up_again(record), *change), 403)

    def test_becoming_privileged_needs_permission(self):
        operations = [
            ("P42", "Users", "u1", {"roles": ["admin"]}),
            ("P42", "Users", "u1", {"privileged": True}),
            ("P42", "Users", "u1", {"roles": ["staff"]}),
            ("P42", "Groups", "staff", {"privileged": True}),
            ("P42", "Groups", "staff", {"members": {"u1"}}),
            # The change is to an ordinary group that is nested in a privileged one.
            ("P42", "Groups", "operators", {"members": {"u1"}}),
        ]
        self.assertEqual(self.bulk(self.connection, operations), [403, 403, 200, 403, 200, 403])
        self.assertEqual(self.users["P42", "u1"]["roles"], ["staff"])
        self.assertNotIn("operators", self.members)
        self.permitted = {"privileged"}
        self.assertEqual(self.bulk(self.connection, operations), [200] * 6)
        # Each source of privilege protects the account, also from losing it.
        self.permitted = set()
        for state, members in (({"privileged": True}, {}), ({"roles": ["admin"]}, {}),
                               ({}, {"admins": {"operators"}, "operators": {"u1"}})):
            with self.subTest(state=state):
                self.users["P42", "u1"] = dict(source=self.connection, **state)
                self.members = members
                lose = {"privileged": False, "roles": []}
                self.assertEqual(
                    self.operate(self.connection, "P42", "Users", "u1", lose), 403)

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
        assignment, bindings = dict(connection=self.connection, sso="A17-P42"), {}
        self.bind(bindings, accounts, self.connection, assignment)
        # The duplicate value and the account from another source bind nothing.
        self.assertEqual(bindings, {"u1": ("A17-P42", "s1")})
        accounts["u1"]["externalId"] = "s9"
        self.bind(bindings, accounts, self.connection, assignment)
        self.assertEqual(bindings, {"u1": ("A17-P42", "s1")})
        # The old value is unique again, but its subject is still bound to u1.
        accounts["u5"] = dict(source=self.connection, externalId="s1")
        self.bind(bindings, accounts, self.connection, assignment)
        self.assertNotIn("u5", bindings)
        # The way in which the subject was bound does not matter.
        proven = {"u4": ("A17-P42", "s1")}
        self.bind(proven, accounts, self.connection, assignment)
        self.assertNotIn("u5", proven)
        # Another SSO configuration has its own subjects.
        self.bind(bindings, accounts, self.connection, dict(assignment, sso="A66-P42"))
        self.assertEqual(bindings["u5"], ("A66-P42", "s1"))
        other = dict(self.connection)
        self.bind(fresh := {}, accounts, self.connection, dict(assignment, connection=other))
        self.assertEqual(fresh, {})

    def test_base_uri(self):
        self.assertTrue(self.accept(self.base))
        self.assertTrue(self.accept(self.issuer + "/scim/v2"))
        for base in ("https://other.example/scim", "http://payroll.example/scim/v2/P42",
                     self.issuer + "/scim?tenant=P42", self.issuer + "/scim#x", self.config,
                     self.issuer.replace("//", "//user@") + "/scim"):
            with self.subTest(base=base):
                self.operated = {self.base, base} if "@" in base else {self.base}
                self.assertFalse(self.accept(base))

    def test_token_for_one_resource(self):
        self.assertEqual(self.token("https://payroll.example/scim/v2/P99"), "invalid_grant")
        args = ("P42", "u1", {"active": False})
        self.assertEqual(self.update(self.token(self.base), *args), 200)
        for resource in (self.config, self.detail["type"]):
            self.assertEqual(self.token(resource), "invalid_grant")
        # The token issued during setup is valid only at the configuration endpoint.
        setup = dict(resource=self.config, connection=self.connection, jkt="key")
        self.assertEqual(self.update(setup, *args), 401)

    def test_requests_need_proof_and_stay_in_the_tenant(self):
        token = self.token(self.base)
        change = {"active": False}
        self.assertEqual(self.update(token, "P42", "u1", change,
                                     scheme="Bearer"), 401)
        self.assertEqual(self.update(token, "P42", "u1", change,
                                     proof="other"), 401)
        self.assertEqual(self.update(token, "P99", "u9", change), 404)
        self.assertNotIn("active", self.users["P99", "u9"])

    def test_disabling_stops_requests_and_keeps_users(self):
        token, before = self.token(self.base), {k: dict(v) for k, v in self.users.items()}
        self.connection["state"] = "disabled"
        self.assertEqual(self.update(token, "P42", "u1", {"active": False}), 401)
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
        self.assertTrue(self.eligible(self.grant, "P42"))
        self.assertFalse(self.eligible(self.grant, "P99"))
        for member in ("iss", "aud", "tenant", "aud_tenant"):
            with self.subTest(member=member):
                self.assertFalse(self.eligible({k: v for k, v in self.grant.items()
                                                if k != member}, "P42"))
                self.assertFalse(self.eligible(dict(self.grant, **{member: "other"}), "P42"))

    def test_same_source_two_targets_and_ambiguity(self):
        other = dict(self.grant, aud_tenant="P99")
        self.assertFalse(self.eligible(other, "P99"))
        self.registrations.append(other)
        self.assertTrue(self.eligible(other, "P99"))
        self.assertFalse(self.eligible(self.grant, "P99"))
        self.assertFalse(self.eligible(other, "P42"))
        self.registrations.append(self.grant.copy())
        self.assertFalse(self.eligible(self.grant, "P42"))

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
        self.assertTrue(self.eligible(outstanding, "P42"))
        self.registrations.clear()
        self.assertFalse(self.eligible(outstanding, "P42"))

    def test_every_grant_carries_signed_target(self):
        for one in (True, False):
            with self.subTest(serves_one_tenant=one):
                grant = self.sign(self.grant, serves_one_tenant=one)
                self.assertEqual(grant.get("aud_tenant"), "P42")

    def test_reassigned_server_rejects_grant_without_target(self):
        # The AS served only P42 when the grant was signed. Now it serves only P99.
        self.registrations = [dict(self.grant, aud_tenant="P99")]
        unsigned = {k: v for k, v in self.grant.items() if k != "aud_tenant"}
        self.assertFalse(self.eligible(unsigned, "P99"))
        self.assertFalse(self.eligible(self.grant, "P99"))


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
        for suffix in ("", "/B9"):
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
        tenants = {(issuer, "B9"): "Acme", (workload, "B9"): "Acme"}
        self.assertTrue(self.may_return(tenants, issuer, workload, "B9"))
        self.assertFalse(self.may_return(tenants | {(workload, "B9"): "Other"},
                                         issuer, workload, "B9"))
        self.assertFalse(self.may_return({(issuer, "B9"): "Acme"}, issuer, workload, "B9"))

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

    def test_tenant_claim_stays_reliable_after_removal(self):
        text = " ".join(section("workload-claims").split())
        for rule in (
                "Once the publisher has committed a registration that relies on an issuer, "
                "a `tenant` claim in any grant that the issuer signs for that authorization "
                "server MUST identify the tenant for which the grant is signed.",
                "The issuer MUST NOT let a workload or tenant choose the value.",
                "continue to apply after the publisher disables or removes the "
                "registration"):
            with self.subTest(rule=rule):
                self.assertIn(rule, text)

    def test_every_failed_rule_has_the_same_error(self):
        text = " ".join(section("workload-validation").split())
        self.assertIn("If a grant fails any of these rules, the server MUST return the "
                      "`invalid_grant` error code. This includes a grant whose `aud_tenant` "
                      "value does not match the tenant of the requested resource.", text)
        self.assertIn("If the server cannot complete a check because of a server failure, "
                      "it responds with an HTTP 5xx status code instead. {{key-refresh}} "
                      "describes the response when the keys are unavailable.", text)
        self.assertNotIn("invalid_target", text)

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
        """The rows of the example table, with each client number resolved."""
        clients = dict(re.findall(r"client (\d) is `([^`]+)`", " ".join(OIDC.split()), re.I))
        return [(tenant, aud_tenant, clients[number], allowed)
                for tenant, aud_tenant, number, allowed in re.findall(
                    r"^\| (A\d+) \| (P\d+) \| (\d) \| (Yes|No)", OIDC, re.M)]

    def test_oidc_example_table(self):
        _, result = oidc_examples()
        rows = self.example_rows()
        self.assertEqual(len(rows), 4)
        # Both clients belong to Payroll, and the first is the one used elsewhere.
        document, = examples(section("client"))
        used = {client for _, _, client, _ in rows}
        self.assertEqual(len(used), 2)
        self.assertIn(document["client_id"], used)
        for client in used:
            self.assertTrue(client.startswith(result["application"] + "/"))
            # A client identifier can reveal a tenant that it names.
            for tenant, aud_tenant, _, _ in rows:
                self.assertNotIn(tenant, client)
                self.assertNotIn(aud_tenant, client)
        configs, connected = {}, set()
        for tenant, aud_tenant, client, allowed in rows:
            # No row can fail only because the tenants already have an SSO configuration.
            self.assertNotIn((tenant, aud_tenant), connected)
            key = (result["issuer"], client, tenant)
            self.assertEqual(self.add(configs, key, aud_tenant),
                             allowed == "Yes")
            if allowed == "Yes":
                connected.add((tenant, aud_tenant))

    @staticmethod
    def ambiguous_saml(records, new):
        # Disabled configurations count, so their state is not considered.
        return any(r["aud_tenant"] != new["aud_tenant"] and r["idp"] == new["idp"]
                   and r["sp"] == new["sp"] and set(r["acs"]) & set(new["acs"])
                   for r in records)

    def test_publisher_rejects_an_ambiguous_saml_configuration(self):
        shared, own = "https://payroll.example/acs", "https://payroll.example/acs/P99"
        record = {"aud_tenant": "P42", "idp": "https://login.example/saml/A17",
                  "sp": "https://payroll.example/sp", "acs": [shared], "state": "active"}
        new = dict(record, aud_tenant="P99", acs=[own, shared])
        for state in ("active", "disabled"):
            with self.subTest(state=state):
                self.assertTrue(self.ambiguous_saml([dict(record, state=state)], new))
        for change in ({"acs": [own]}, {"sp": "https://payroll.example/sp/P99"},
                       {"idp": "https://login.example/saml/A66"}, {"aud_tenant": "P42"}):
            with self.subTest(change=change):
                self.assertFalse(self.ambiguous_saml([record], dict(new, **change)))

    def test_disabling_at_the_publisher_stops_sign_in(self):
        # P42 is committed. Setup for P99 with the same client must not be.
        key = ("https://login.example", "payroll", "A17")
        publisher = {}  # (key, application tenant) -> state
        for aud_tenant in ("P42", "P99"):
            if self.add({k: t for k, t in publisher}, key, aud_tenant):
                publisher[key, aud_tenant] = "active"
        self.assertEqual(list(publisher), [(key, "P42")])
        publisher[key, "P42"] = "disabled"
        # The check before a sign-in code does not know the application tenant.
        self.assertFalse(any(k == key and state == "active"
                             for (k, _), state in publisher.items()))
        # A disabled configuration still blocks another application tenant.
        self.assertFalse(self.add({k: t for k, t in publisher}, key, "P99"))

    def test_saml_shared_audience_and_location(self):
        a17 = "https://login.example/saml/A17"
        a66 = "https://login.example/saml/A66"
        audience = "https://payroll.example/sp"
        acs = "https://payroll.example/acs"
        configs = {}
        self.assertTrue(self.add(configs, (a17, audience, acs), "P42"))
        self.assertTrue(self.add(configs, (a66, audience, acs), "P99"))
        # A third configuration with the same issuer, audience and location.
        self.assertFalse(self.add(configs, (a17, audience, acs), "P77"))
        self.assertTrue(self.add(configs, (a17, audience, acs + "/P77"),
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
        token = dict(zip(("iss", "aud", "tenant"), key), aud_tenant="P42")
        for audience in ("payroll", ["payroll"]):
            with self.subTest(audience=audience):
                self.assertEqual(self.id_token_tenant(
                    application, "payroll", dict(token, aud=audience)), "P42")
        for audience in ("payroll-P99", ["payroll-P99"], []):
            with self.subTest(audience=audience):
                self.assertIsNone(self.id_token_tenant(
                    application, "payroll", dict(token, aud=audience)))
        # Only the publisher removed P42. It then configured P99 with the same client.
        self.assertIsNone(self.id_token_tenant(
            application, "payroll", dict(token, aud_tenant="P99")))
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
        _, result = oidc_examples()
        document, = examples(section("client"))
        oidc = {(result["issuer"], client, tenant): aud_tenant
                for tenant, aud_tenant, client, allowed in self.example_rows()
                if allowed == "Yes"}
        audience, acs = "https://payroll.example/sp", "https://payroll.example/acs"
        a66 = "https://login.example/saml/A66"
        saml = {("https://login.example/saml/A17", audience, acs): "P42",
                (a66, audience, acs): "P99"}
        for name, configs, key in (("oidc", oidc, (result["issuer"], document["client_id"], "A66")),
                                  ("saml", saml, (a66, audience, acs))):
            with self.subTest(protocol=name):
                self.assertIsNone(self.sign_in(configs, key, intended="P42"))
                self.assertEqual(self.sign_in(configs, key, intended="P99"), "P99")
                self.assertEqual(self.sign_in(configs, key), "P99")


if __name__ == "__main__":
    unittest.main()
