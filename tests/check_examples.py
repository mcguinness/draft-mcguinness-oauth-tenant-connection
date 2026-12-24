"""Check the draft examples and HTTP exchange. No network or clock required."""

import base64
import hashlib
import json
import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

ROOT = Path(__file__).resolve().parents[1]
DRAFT = (ROOT / "draft-mcguinness-oauth-tenant-connection.md").read_text(encoding="utf-8")
EXAMPLES = ROOT / "examples"
CLIENT = "https://payroll.example/clients/P42"
DIRECTORY = "https://login.example"
BUILD = "https://build.example"
TYPE_PREFIX = "urn:ietf:params:oauth:tenant-connection:"


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate member")
    return result


def section(anchor):
    """Select a draft section by its stable Markdown identifier."""
    heading = re.search(r"^(#+) .+ \{#" + re.escape(anchor) + r"\}$", DRAFT, re.M)
    if not heading:
        raise ValueError(f"missing section {anchor}")
    following = DRAFT[heading.end():]
    return re.split(r"^#{1,%d} " % len(heading[1]), following, maxsplit=1, flags=re.M)[0]


OVERVIEW = section("overview")
OIDC = section("oidc")
SCIM = section("scim")
WORKLOAD = section("workload")
ACCESS = section("access")
INITIATION = section("initiation")
JWT_POP = "urn:ietf:params:oauth:grant-type:jwt-pop"


def fixture(name):
    """Load an example JSON document from the examples directory."""
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"),
                      object_pairs_hook=unique)


def examples(text):
    return [json.loads(block, object_pairs_hook=unique)
            for block in re.findall(r"~~~ json\n(.*?)\n~~~", text, re.S)]


def form(encoded):
    return unique(parse_qsl(encoded, strict_parsing=True, keep_blank_values=True))


def message(block):
    # Unfold only the line breaks inserted for display in the appendix.
    head, _, body = block.partition("\n\n")
    start, *headers = head.replace("\n  ", "").splitlines()
    fields = unique([line.split(": ", 1) for line in headers])
    if start.startswith("POST "):
        body = body.replace("\n  ", "")
        if len(body.encode("ascii")) != int(fields["Content-Length"]):
            raise ValueError("incorrect form length")
        body = form(body)
    elif body:
        body = json.loads(body, object_pairs_hook=unique)
    return start, fields, body


class Examples(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saml, cls.sign_in = examples(OVERVIEW)
        cls.oidc, cls.oidc_result = examples(OIDC)
        cls.scim, cls.scim_result = examples(SCIM)
        cls.wag, cls.workload, _ = examples(WORKLOAD)
        cls.metadata = fixture("authorization-server-metadata.json")
        cls.registration = fixture("client-registration.json")
        blocks = re.findall(r"~~~\n(.*?)\n~~~", DRAFT.split("--- back")[1], re.S)
        (cls.push, cls.created, cls.authorize, cls.found, cls.redeem,
         cls.issued, cls.read, cls.result, cls.later, cls.error) = map(message, blocks)
        cls.assertion, = examples(ACCESS)
        cls.par, cls.reference = cls.push[2], cls.created[2]
        cls.par["authorization_details"] = json.loads(
            cls.par["authorization_details"], object_pairs_hook=unique)
        cls.redirect = form(urlsplit(cls.authorize[0].split()[1]).query)
        cls.location = urlsplit(cls.found[1]["Location"])
        cls.callback = form(cls.location.query)
        cls.redemption, cls.token = cls.redeem[2], cls.issued[2]

    def test_http_exchange(self):
        for request, endpoint, method in [
            (self.push, "pushed_authorization_request_endpoint", "POST"),
            (self.authorize, "authorization_endpoint", "GET"),
            (self.redeem, "token_endpoint", "POST"),
            (self.read, "tenant_configuration_endpoint", "GET"),
            (self.later, "token_endpoint", "POST"),
        ]:
            uri = urlsplit(self.metadata[endpoint])
            verb, target, version = request[0].split()
            self.assertEqual((verb, urlsplit(target).path, version),
                             (method, uri.path, "HTTP/1.1"))
            self.assertEqual(request[1]["Host"], uri.netloc)
            if method == "POST":
                self.assertEqual(request[1]["Content-Type"], "application/x-www-form-urlencoded")
        self.assertEqual(self.found[0], "HTTP/1.1 302 Found")
        self.assertEqual(self.location._replace(query="").geturl(), self.par["redirect_uri"])
        for response, status in [(self.created, 201), (self.issued, 200),
                                 (self.result, 200), (self.error, 400)]:
            self.assertEqual(response[0].split()[:2], ["HTTP/1.1", str(status)])
            self.assertEqual(response[1]["Content-Type"], "application/json")
            self.assertEqual(response[1]["Cache-Control"], "no-store")
        self.assertEqual(self.error[2], {"error": "invalid_authorization_details"})
        self.assertEqual(len({r[1]["DPoP"] for r in (self.push, self.redeem, self.read,
                                                self.later)}), 4)
        self.assertEqual(self.result[2], self.sign_in)

    def test_one_service_and_one_configuration(self):
        for details, result, service, issuer, tenant, request_keys, result_keys in [
            (self.wag, self.workload, "workload", BUILD, "B9",
             {"authorization_server"}, {"workload_issuer"}),
            (self.saml, self.sign_in, "saml", DIRECTORY, "A17",
             {"sp_entity_id", "sp_metadata_uri"}, {"idp_entity_id", "idp_metadata_uri", "acs_locations"}),
            (self.oidc, self.oidc_result, "oidc", DIRECTORY, "A17",
             set(), set()),
        ]:
            with self.subTest(service=service):
                self.assertIsInstance(details, list)
                detail, = details
                self.assertEqual(detail["type"], TYPE_PREFIX + service)
                self.assertEqual(detail["aud_tenant"], "P42")
                self.assertEqual(detail["tenant"], tenant)
                self.assertEqual(set(detail), {"type", "tenant", "aud_tenant"} | request_keys)
                identity = {"type": detail["type"], "application": "https://payroll.example", "issuer": issuer,
                            "tenant": detail["tenant"], "aud_tenant": detail["aud_tenant"]}
                self.assertIsInstance(result, dict)
                self.assertEqual(set(result), set(identity) | result_keys)
                self.assertEqual({key: result[key] for key in identity}, identity)

    def test_provisioning_reverses_the_sign_in_roles(self):
        (sso,), (detail,), result = self.oidc, self.scim, self.scim_result
        self.assertEqual(detail, {"type": TYPE_PREFIX + "scim",
                                  "tenant": sso["aud_tenant"], "aud_tenant": sso["tenant"]})
        self.assertEqual({k: v for k, v in result.items() if k != "scim_base_uri"},
                         dict(detail, application=self.oidc_result["issuer"],
                              issuer=self.wag[0]["authorization_server"]))
        base = urlsplit(result["scim_base_uri"])
        self.assertEqual((base.scheme, base.username, base.query, base.fragment),
                         ("https", None, "", ""))
        rows = re.findall(r"^\| ([^|]+) \| [^|]*`(\w+)`\) \| [^|]*`(\w+)`\) \|$", SCIM, re.M)
        self.assertEqual(rows, [("SSO", sso["aud_tenant"], sso["tenant"]),
                                ("User provisioning", detail["aud_tenant"], detail["tenant"])])

    def test_oauth_uri_registrations(self):
        proposed = re.findall(r"^\* URN: `([^`]+)`$", DRAFT, re.M)
        self.assertCountEqual(proposed, [item["type"] for item in
                                         self.saml + self.oidc + self.scim + self.wag])

    def test_discovery(self):
        m = self.metadata
        self.assertEqual(m["issuer"], DIRECTORY)
        self.assertEqual(m["response_types_supported"], ["code"])
        self.assertCountEqual(m["authorization_details_types_supported"],
                              [self.saml[0]["type"], self.oidc[0]["type"]])
        self.assertIs(m["authorization_response_iss_parameter_supported"], True)
        self.assertIn("private_key_jwt", m["token_endpoint_auth_methods_supported"])
        self.assertIn("S256", m["code_challenge_methods_supported"])
        self.assertTrue(m["token_endpoint_auth_signing_alg_values_supported"])
        self.assertTrue(m["dpop_signing_alg_values_supported"])
        self.assertCountEqual(m["grant_types_supported"], [
            "authorization_code", JWT_POP, "urn:ietf:params:oauth:grant-type:deferred"])
        self.assertIs(m["deferred_token_response_supported"], True)
        self.assertEqual(m["revocation_endpoint_token_type_values_supported"],
                         ["urn:ietf:params:oauth:token-type:deferral-code"])
        self.assertIn("jkt", m["jwt_grant_cnf_methods_supported"])
        for name in ("pushed_authorization_request_endpoint", "authorization_endpoint",
                     "token_endpoint", "tenant_configuration_endpoint", "jwks_uri",
                     "revocation_endpoint"):
            self.assertTrue(m[name].startswith(DIRECTORY + "/"), name)

    def test_deferred_response(self):
        block, = re.findall(r"~~~ http-message\n(.*?)\n~~~", section("deferral"), re.S)
        start, fields, body = message(block)
        self.assertEqual(body, fixture("deferred.json")["response"])
        self.assertEqual(start, "HTTP/1.1 400 Bad Request")
        self.assertEqual(fields["Cache-Control"], "no-store")
        self.assertEqual(set(body), {"error", "deferral_code", "expires_in", "interval"})
        self.assertEqual(body["error"], "authorization_pending")
        self.assertLess(body["interval"], body["expires_in"])

    def test_registered_client(self):
        client = self.registration
        self.assertEqual(client["client_id"], self.par["client_id"])
        self.assertIn(self.par["redirect_uri"], client["redirect_uris"])
        self.assertCountEqual(client["authorization_details_types"],
                              self.metadata["authorization_details_types_supported"])
        self.assertEqual(client["token_endpoint_auth_method"], "private_key_jwt")
        self.assertIn(client["token_endpoint_auth_method"],
                      self.metadata["token_endpoint_auth_methods_supported"])
        self.assertEqual(client["token_endpoint_auth_signing_alg"], "ES256")
        self.assertIn(client["token_endpoint_auth_signing_alg"],
                      self.metadata["token_endpoint_auth_signing_alg_values_supported"])

    def test_setup_initiation_request(self):
        block, = re.findall(r"~~~ http-message\n(.*?)\n~~~", INITIATION, re.S)
        # Unfold the request target. The version stands on its own line.
        start, fields, body = message(block.replace("\n  HTTP/1.1", " HTTP/1.1"))
        method, target, version = start.split()
        self.assertEqual((method, version, body), ("GET", "HTTP/1.1", ""))
        registered = urlsplit(self.registration["initiate_tenant_connection_uri"])
        self.assertEqual((registered.scheme, registered.netloc, registered.query,
                          registered.fragment), ("https", fields["Host"], "", ""))
        self.assertEqual(f"https://{registered.netloc}", self.sign_in["application"])
        self.assertEqual(urlsplit(target).path, registered.path)
        # With only iss, the request looks the same as a login initiation request.
        self.assertNotEqual(self.registration["initiate_tenant_connection_uri"],
                            self.registration["initiate_login_uri"])
        detail, = self.saml
        self.assertEqual(form(urlsplit(target).query), {
            "iss": self.metadata["issuer"], "tenant": detail["tenant"], "type": detail["type"]})
        defined = re.findall(r"^`(\w+)`\n: ", section("initiation-request"), re.M)
        self.assertEqual(defined, ["iss", "tenant", "type"])
        self.assertIn("* Client Metadata Name: `initiate_tenant_connection_uri`\n", DRAFT)

    def test_provisioning_setup_after_sso(self):
        block, = re.findall(r"~~~ http-message\n(.*?)\n   ~~~", section("linked-setup"), re.S)
        block = re.sub(r"^   ", "", block, flags=re.M).replace("\n  HTTP/1.1", " HTTP/1.1")
        start, fields, body = message(block)
        method, target, version = start.split()
        self.assertEqual((method, version, body), ("GET", "HTTP/1.1", ""))
        # The publisher of the SCIM service sends the browser to the application.
        detail, = self.scim
        initiation = fixture("scim.json")["client_registration"]["initiate_tenant_connection_uri"]
        self.assertEqual(initiation, f"https://{fields['Host']}{urlsplit(target).path}")
        self.assertEqual(f"https://{fields['Host']}", self.scim_result["application"])
        self.assertEqual(form(urlsplit(target).query), {
            "iss": self.scim_result["issuer"], "tenant": detail["tenant"],
            "type": detail["type"]})

    def test_pushed_request_and_callback(self):
        self.assertEqual(self.par["response_type"], "code")
        self.assertEqual(self.par["authorization_details"], self.saml)
        self.assertEqual(self.par["client_id"], CLIENT)
        self.assertGreater(self.reference["expires_in"], 0)
        self.assertEqual(self.redirect, {"client_id": CLIENT,
                                         "request_uri": self.reference["request_uri"]})
        self.assertEqual(self.callback["state"], self.par["state"])
        self.assertEqual(self.callback["iss"], self.metadata["issuer"])
        self.assertEqual(self.redemption["grant_type"], "authorization_code")
        self.assertEqual(self.redemption["code"], self.callback["code"])
        self.assertEqual(self.redemption["client_id"], CLIENT)
        self.assertEqual(self.redemption["redirect_uri"], self.par["redirect_uri"])
        self.assertNotIn("authorization_details", self.redemption)

    def test_client_auth_and_pkce(self):
        for request in (self.par, self.redemption):
            self.assertEqual(request["client_assertion_type"],
                             "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
        self.assertNotEqual(self.par["client_assertion"], self.redemption["client_assertion"])
        self.assertEqual(self.par["code_challenge_method"], "S256")
        verifier = self.redemption["code_verifier"]
        self.assertRegex(verifier, r"^[A-Za-z0-9._~-]{43,128}$")
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        self.assertEqual(self.par["code_challenge"], challenge)

    def test_token_and_configuration_get(self):
        self.assertEqual(self.token["authorization_details"], self.par["authorization_details"])
        self.assertNotIn("refresh_token", self.token)
        self.assertEqual(self.token["token_type"], "DPoP")
        self.assertIs(type(self.token["expires_in"]), int)
        self.assertTrue(0 < self.token["expires_in"] <= 300)
        endpoint = urlsplit(self.metadata["tenant_configuration_endpoint"])
        self.assertFalse(endpoint.query or endpoint.fragment)
        self.assertFalse(self.read[2])
        self.assertNotIn("?", self.read[0])
        self.assertEqual(self.read[1]["Authorization"], "DPoP " + self.token["access_token"])
        self.assertEqual(self.read[1]["Accept"], "application/json")

    def test_connection_assertion(self):
        claims, request = self.assertion, self.later[2]
        detail, = self.saml
        # The application is the caller, so the tenant values are exchanged.
        self.assertEqual((claims["tenant"], claims["aud_tenant"]),
                         (detail["aud_tenant"], detail["tenant"]))
        self.assertEqual(claims["sub"], claims["tenant"])
        self.assertEqual(claims["iss"], CLIENT)
        self.assertNotEqual(claims["sub"], claims["iss"])  # Not a client assertion.
        self.assertEqual(claims["aud"], self.metadata["issuer"])
        self.assertTrue(0 < claims["exp"] - claims["iat"] <= 300)
        self.assertTrue(claims["jti"])
        self.assertEqual(set(claims["cnf"]), {"jkt"})
        self.assertRegex(claims["cnf"]["jkt"], r"^[A-Za-z0-9_-]{43}$")
        self.assertEqual(set(request), {"grant_type", "assertion", "resource"})
        self.assertEqual(request["grant_type"], JWT_POP)
        self.assertEqual(request["resource"], self.metadata["tenant_configuration_endpoint"])
        self.assertEqual(claims["resource"], request["resource"])
        self.assertEqual(claims["authorization_details"], self.saml)

    def test_publisher_assertion(self):
        rows = re.findall(r"^\| (`.+`) \| `([^`]+)` \|$", section("assertion"), re.M)
        claims = {name: value for names, value in rows
                  for name in re.findall(r"`([^`]+)`", names)}
        server = self.wag[0]["authorization_server"]
        # Payroll advertises its own endpoint, at the origin of its server.
        endpoint, = re.findall(r"`tenant_configuration_endpoint`\s+value\s+`([^`]+)`",
                               section("assertion"))
        self.assertEqual(urlsplit(endpoint)[:2], urlsplit(server)[:2])
        # The publisher is the caller, so the tenant values are not exchanged.
        self.assertEqual(claims, {
            "iss": self.metadata["issuer"],
            "sub": self.saml[0]["tenant"],
            "tenant": self.saml[0]["tenant"],
            "aud": server,
            "aud_tenant": self.saml[0]["aud_tenant"],
            "resource": endpoint,
        })

    def test_assertion_media_type(self):
        typ = re.search(r"`typ`[^`]*\s+set\s+to\s+`([^`]+)`", ACCESS)[1]
        self.assertIn("* Subtype name: " + typ + "\n", DRAFT)

    def test_workload_assignment(self):
        self.assertEqual(self.workload["issuer"], BUILD)
        self.assertEqual(self.wag[0]["authorization_server"], "https://as.payroll.example")
        self.assertNotEqual(self.wag[0]["authorization_server"], self.metadata["issuer"])

    def test_service_examples_match_setup(self):
        for name, profile in (("oidc", OIDC), ("scim", SCIM), ("workload", WORKLOAD)):
            with self.subTest(name=name):
                ex = fixture(name + ".json")
                details, result, *_ = examples(profile)
                self.assertEqual(ex["authorization_details"], details)
                self.assertEqual(ex["configuration"], result)
                server, client = ex["publisher_metadata"], ex["client_registration"]
                self.assertEqual(server["issuer"], result["issuer"])
                self.assertEqual(server["authorization_details_types_supported"], [result["type"]])
                self.assertEqual(client["authorization_details_types"], [result["type"]])
                self.assertEqual(client["token_endpoint_auth_method"], "private_key_jwt")
                self.assertIn(client["token_endpoint_auth_method"],
                              server["token_endpoint_auth_methods_supported"])
                self.assertIn(client["token_endpoint_auth_signing_alg"],
                              server["token_endpoint_auth_signing_alg_values_supported"])
                self.assertIn("S256", server["code_challenge_methods_supported"])
                self.assertTrue(server["dpop_signing_alg_values_supported"])
                self.assertIs(server["authorization_response_iss_parameter_supported"], True)
                for key in ("token_endpoint", "authorization_endpoint",
                            "pushed_authorization_request_endpoint", "tenant_configuration_endpoint"):
                    self.assertTrue(server[key].startswith(result["issuer"] + "/"))
                for uri in client["redirect_uris"]:
                    self.assertTrue(uri.startswith(result["application"] + "/"))

    def test_minimal_oidc(self):
        ex = fixture("oidc.json")
        claims, reg = ex["id_token_claims"], ex["client_registration"]
        self.assertEqual(ex["publisher_metadata"]["grant_types_supported"], ["authorization_code"])
        self.assertNotIn("authorization_server", ex["authorization_details"][0])
        self.assertEqual(claims["aud"], reg["client_id"])
        self.assertEqual(claims["iss"], self.oidc_result["issuer"])
        for key in ("tenant", "aud_tenant"):
            self.assertEqual(claims[key], self.oidc_result[key])

    def test_saml_metadata(self):
        sp = ET.parse(EXAMPLES / "saml-sp.xml").getroot()
        idp = ET.parse(EXAMPLES / "saml-idp.xml").getroot()
        ns = {"m": "urn:oasis:names:tc:SAML:2.0:metadata"}
        self.assertEqual(sp.get("entityID"), self.saml[0]["sp_entity_id"])
        self.assertEqual(idp.get("entityID"), self.sign_in["idp_entity_id"])
        self.assertEqual(sp.findtext(".//m:NameIDFormat", namespaces=ns),
                         idp.findtext(".//m:NameIDFormat", namespaces=ns))
        locations = [a.get("Location") for a in sp.findall(".//m:AssertionConsumerService", ns)]
        self.assertEqual(locations, self.sign_in["acs_locations"])
        service = sp.find(".//m:AttributeConsumingService[@isDefault='true']", ns)
        email = service.find("m:RequestedAttribute[@isRequired='true']", ns)
        self.assertEqual(email.get("Name"), "urn:oid:0.9.2342.19200300.100.1.3")

    def test_provisioning_access(self):
        ex = fixture("scim.json")
        server, reg = ex["publisher_metadata"], ex["client_registration"]
        self.assertIn(JWT_POP, server["grant_types_supported"])
        self.assertIn("jkt", server["jwt_grant_cnf_methods_supported"])
        claims, request = ex["connection_assertion"], ex["token_request"]
        self.assertEqual(claims["iss"], reg["client_id"])
        self.assertEqual(claims["aud"], server["issuer"])
        self.assertEqual(claims["tenant"], claims["sub"])
        self.assertEqual(claims["tenant"], self.scim_result["aud_tenant"])
        self.assertEqual(claims["aud_tenant"], self.scim_result["tenant"])
        self.assertEqual(claims["authorization_details"], self.scim)
        self.assertTrue(0 < claims["exp"] - claims["iat"] <= 300)
        self.assertEqual(set(claims["cnf"]), {"jkt"})
        self.assertEqual(set(request), {"resource", "grant_type", "assertion"})
        self.assertEqual(request["grant_type"], JWT_POP)
        base = self.scim_result["scim_base_uri"]
        self.assertNotEqual(base, server["tenant_configuration_endpoint"])
        self.assertEqual(request["resource"], base)
        self.assertEqual(claims["resource"], base)
        response, call = ex["token_response"], ex["scim_request"]
        self.assertEqual(response["authorization_details"], self.scim)
        self.assertEqual(response["token_type"], "DPoP")
        self.assertTrue(0 < response["expires_in"] <= 300)
        self.assertEqual(call["authorization"], "DPoP " + response["access_token"])
        self.assertEqual((call["method"], call["url"]), ("GET", base + "/Users"))

    def test_registered_workload(self):
        ex = fixture("workload.json")
        self.assertEqual(ex["workload_metadata"]["issuer"], self.workload["workload_issuer"])
        self.assertEqual(ex["registration_claims"], examples(WORKLOAD)[2])
        self.assertEqual(ex["registration_claims"]["tenant"], self.workload["tenant"])
        self.assertEqual(ex["registration_claims"]["aud_tenant"], self.workload["aud_tenant"])

    def test_sso_configuration(self):
        app, issuer = self.sign_in["application"], self.sign_in["issuer"]
        self.assertEqual(issuer, self.metadata["issuer"])
        self.assertEqual(urlsplit(CLIENT).netloc, urlsplit(app).netloc)
        self.assertEqual(self.saml[0]["sp_entity_id"], app + "/sp/P42")
        self.assertEqual(self.saml[0]["sp_metadata_uri"], app + "/md/P42")
        self.assertEqual(self.sign_in["idp_entity_id"], issuer + "/saml/A17")
        self.assertEqual(self.sign_in["idp_metadata_uri"], issuer + "/md/A17")
        self.assertEqual(self.sign_in["acs_locations"], [app + "/acs/P42"])
        self.assertEqual(self.oidc_result["issuer"], issuer)
        for callback in self.registration["redirect_uris"]:
            self.assertEqual(urlsplit(callback).netloc, urlsplit(app).netloc)


if __name__ == "__main__":
    unittest.main()
