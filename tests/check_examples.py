"""Check the draft examples and HTTP exchange. No network or clock required."""

import json
import re
import unittest
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

ROOT = Path(__file__).resolve().parents[1]
DRAFT = (ROOT / "draft-mcguinness-oauth-tenant-connection.md").read_text(encoding="utf-8")
EXAMPLES = ROOT / "examples"
CLIENT = "https://payroll.example/oauth/client"
DIRECTORY = "https://login.example"
PROVISIONER = "https://login.example/oauth/client"  # The identity provider as a client.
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


SAML = section("saml")
SCIM = section("scim")
API_ACCESS = section("api-access")
WORKLOAD = section("workload")
ACCESS = section("access")
SETUP = section("authorization")
GRANT_PROFILE = "urn:ietf:params:oauth:grant-profile:tenant-connection"
JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
INITIATION = section("initiation")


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
    # Unfold only the line breaks inserted for display in the draft.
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


def messages(text):
    return [message(block)
            for block in re.findall(r"~~~ http-message\n(.*?)\n~~~", text, re.S)]


def oidc_examples():
    """The common setup examples use OpenID Connect, which adds no members."""
    details, = examples(section("details"))
    return details, messages(section("config-response"))[0][2]


class Examples(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saml, cls.sign_in = examples(SAML)
        cls.oidc, cls.oidc_result = oidc_examples()
        cls.scim, cls.scim_result = examples(SCIM)
        cls.api, = examples(API_ACCESS)
        cls.api_token, = messages(API_ACCESS)
        cls.wag, cls.workload, _ = examples(WORKLOAD)
        cls.metadata = fixture("authorization-server-metadata.json")
        cls.registration = fixture("client-registration.json")
        cls.push, cls.issued, cls.read, cls.result = messages(SETUP)
        cls.later, cls.redeem = messages(ACCESS)
        cls.assertion, = examples(ACCESS)
        cls.par, cls.token = cls.push[2], cls.issued[2]
        cls.par["authorization_details"] = json.loads(
            cls.par["authorization_details"], object_pairs_hook=unique)

    def test_http_exchange(self):
        for request, endpoint, method in [
            (self.push, "pushed_authorization_request_endpoint", "POST"),
            (self.read, "tenant_configuration_endpoint", "GET"),
        ]:
            uri = urlsplit(self.metadata[endpoint])
            verb, target, version = request[0].split()
            self.assertEqual((verb, urlsplit(target).path, version),
                             (method, uri.path, "HTTP/1.1"))
            self.assertEqual(request[1]["Host"], uri.netloc)
            if method == "POST":
                self.assertEqual(request[1]["Content-Type"], "application/x-www-form-urlencoded")
        self.assertEqual(self.later[0], "POST /token HTTP/1.1")
        self.assertEqual("https://" + self.later[1]["Host"], self.scim_result["issuer"])
        self.assertEqual(self.later[1]["Content-Type"], "application/x-www-form-urlencoded")
        for response in (self.issued, self.result):
            self.assertEqual(response[0], "HTTP/1.1 200 OK")
            self.assertEqual(response[1]["Content-Type"], "application/json")
            self.assertEqual(response[1]["Cache-Control"], "no-store")
        self.assertEqual(len({r[1]["DPoP"] for r in (self.push, self.read, self.later)}), 3)

    def test_one_service_and_one_configuration(self):
        for details, result, service, issuer, tenant, request_keys, result_keys in [
            (self.wag, self.workload, "workload", BUILD, "AcmeBuilds",
             {"authorization_server"}, {"workload_issuer"}),
            (self.saml, self.sign_in, "saml", DIRECTORY, "AcmeStaff",
             {"sp_entity_id", "sp_metadata_uri"}, {"idp_entity_id", "idp_metadata_uri", "acs_location"}),
            (self.oidc, self.oidc_result, "oidc", DIRECTORY, "AcmeStaff",
             set(), set()),
        ]:
            with self.subTest(service=service):
                self.assertIsInstance(details, list)
                detail, = details
                self.assertEqual(detail["type"], TYPE_PREFIX + service)
                self.assertEqual(detail["aud_tenant"], "AcmeProd")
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
        self.assertEqual(proposed.pop(), GRANT_PROFILE)
        self.assertCountEqual(proposed, [item["type"] for item in
                                         self.saml + self.oidc + self.scim + self.api + self.wag])

    def test_discovery(self):
        m = self.metadata
        self.assertEqual(m["issuer"], DIRECTORY)
        self.assertEqual(m["response_types_supported"], ["code"])
        self.assertCountEqual(m["authorization_details_types_supported"],
                              [self.saml[0]["type"], self.oidc[0]["type"], self.api[0]["type"]])
        self.assertIs(m["authorization_response_iss_parameter_supported"], True)
        self.assertIn("private_key_jwt", m["token_endpoint_auth_methods_supported"])
        self.assertIn("S256", m["code_challenge_methods_supported"])
        self.assertTrue(m["token_endpoint_auth_signing_alg_values_supported"])
        self.assertTrue(m["dpop_signing_alg_values_supported"])
        self.assertCountEqual(m["grant_types_supported"], [
            "authorization_code", "client_credentials", JWT_BEARER, "urn:ietf:params:oauth:grant-type:deferred"])
        self.assertEqual(m["authorization_grant_profiles_supported"], [GRANT_PROFILE])
        self.assertIs(m["deferred_token_response_supported"], True)
        self.assertEqual(m["revocation_endpoint_token_type_values_supported"],
                         ["urn:ietf:params:oauth:token-type:deferral-code"])
        for name in ("pushed_authorization_request_endpoint", "authorization_endpoint",
                     "token_endpoint", "tenant_configuration_endpoint", "jwks_uri",
                     "revocation_endpoint"):
            self.assertTrue(m[name].startswith(DIRECTORY + "/"), name)

    def test_deferred_response(self):
        block, = re.findall(r"~~~ http-message\n(.*?)\n~~~", section("deferral"), re.S)
        start, fields, body = message(block)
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
        self.assertEqual(client["token_endpoint_auth_methods_supported"], ["private_key_jwt"])
        self.assertIn("private_key_jwt", self.metadata["token_endpoint_auth_methods_supported"])
        self.assertEqual(client["token_endpoint_auth_signing_alg"], "ES256")
        self.assertIn(client["token_endpoint_auth_signing_alg"],
                      self.metadata["token_endpoint_auth_signing_alg_values_supported"])

    def test_client_id_metadata_document(self):
        document, = examples(section("client"))
        self.assertEqual(document["client_id"], CLIENT)
        # The file in the examples directory adds members for sign-in.
        self.assertEqual({k: self.registration[k] for k in document}, document)
        self.assertIs(self.metadata["client_id_metadata_document_supported"], True)
        for uri in (*document["redirect_uris"], document["jwks_uri"],
                    document["initiate_tenant_connection_uri"]):
            self.assertEqual(urlsplit(uri)[:2], urlsplit(CLIENT)[:2])
        # One document serves every customer, so it names no tenant.
        detail, = self.oidc
        for tenant in (detail["tenant"], detail["aud_tenant"]):
            self.assertNotIn(tenant, json.dumps(document))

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
        self.assertEqual(f"https://{fields['Host']}", self.scim_result["application"])
        self.assertEqual(form(urlsplit(target).query), {
            "iss": self.scim_result["issuer"], "tenant": detail["tenant"],
            "type": detail["type"]})

    def test_pushed_request(self):
        self.assertEqual(self.par["response_type"], "code")
        self.assertEqual(self.par["authorization_details"], self.oidc)
        self.assertEqual(self.par["client_id"], CLIENT)
        self.assertEqual(self.par["client_assertion_type"],
                         "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
        self.assertTrue(self.par["client_assertion"])
        self.assertTrue(self.par["state"])
        self.assertEqual(self.par["code_challenge_method"], "S256")
        self.assertRegex(self.par["code_challenge"], r"^[A-Za-z0-9_-]{43}$")
        self.assertFalse({"scope", "resource"} & set(self.par))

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

    def test_access_token_request(self):
        request = self.later[2]
        self.assertEqual(set(request), {
            "grant_type", "client_assertion_type", "client_assertion",
            "authorization_details", "resource"})
        self.assertEqual(request["grant_type"], "client_credentials")
        self.assertEqual(request["client_assertion_type"], self.par["client_assertion_type"])
        self.assertNotEqual(request["client_assertion"], self.par["client_assertion"])
        # The tenants keep the direction that they had at setup.
        self.assertEqual(json.loads(request["authorization_details"],
                                    object_pairs_hook=unique), self.scim)
        self.assertEqual(request["resource"], self.scim_result["scim_base_uri"])

    def test_connection_assertion(self):
        claims, (start, fields, request) = self.assertion, self.redeem
        self.assertEqual((start, fields["Host"]), (self.later[0], self.later[1]["Host"]))
        self.assertEqual(request, {"grant_type": JWT_BEARER,
                                   "assertion": "EXAMPLE_CONNECTION_ASSERTION",
                                   "resource": self.later[2]["resource"]})
        # The application acts as itself, not as an OAuth client.
        self.assertEqual(claims["iss"], self.scim_result["application"])
        self.assertEqual(claims["sub"], claims["iss"])
        self.assertNotEqual(claims["iss"], PROVISIONER)
        self.assertEqual(claims["aud"], self.scim_result["issuer"])
        # It requests the same access as with client credentials.
        detail, = self.scim
        self.assertEqual((claims["tenant"], claims["aud_tenant"]),
                         (detail["aud_tenant"], detail["tenant"]))
        self.assertEqual(claims["resource"], request["resource"])
        self.assertTrue(0 < claims["exp"] - claims["iat"] <= 300)
        self.assertRegex(claims["cnf"]["jkt"], r"^[A-Za-z0-9_-]{43}$")
        typ = re.search(r"`typ`[^`]*\s+set\s+to\s+`([^`]+)`", ACCESS)[1]
        self.assertEqual(typ, "oauth-wag+jwt")  # Section 5.1 of the workload grant draft.

    def test_api_access_request(self):
        (detail,), (start, fields, request) = self.api, self.api_token
        common = {"type": TYPE_PREFIX + "api-access", "tenant": "AcmeStaff",
                  "aud_tenant": "AcmeProd"}
        self.assertEqual(detail, dict(common, locations=["https://api.login.example"],
                                      scope="directory.read"))
        self.assertEqual(start, "POST /token HTTP/1.1")
        self.assertEqual(f"https://{fields['Host']}/token", self.metadata["token_endpoint"])
        self.assertEqual(json.loads(request["authorization_details"],
                                    object_pairs_hook=unique), [common])
        self.assertIn(request["resource"], detail["locations"])
        self.assertEqual({k: v for k, v in request.items()
                          if k not in ("authorization_details", "resource")},
                         {k: v for k, v in self.later[2].items()
                          if k not in ("authorization_details", "resource")})
        self.assertLessEqual(set(detail["scope"].split()),
                             set(self.registration["scope"].split()))

    def test_client_registers_both_grants(self):
        self.assertEqual(self.registration["grant_types"],
                         ["authorization_code", "client_credentials"])
        self.assertLessEqual(set(self.registration["grant_types"]),
                             set(self.metadata["grant_types_supported"]))

    def test_workload_assignment(self):
        self.assertEqual(self.workload["issuer"], BUILD)
        self.assertEqual(self.wag[0]["authorization_server"], "https://as.payroll.example")
        self.assertNotEqual(self.wag[0]["authorization_server"], self.metadata["issuer"])

    def test_sso_configuration(self):
        app, issuer = self.sign_in["application"], self.sign_in["issuer"]
        self.assertEqual(issuer, self.metadata["issuer"])
        self.assertEqual(urlsplit(CLIENT).netloc, urlsplit(app).netloc)
        self.assertEqual(self.saml[0]["sp_entity_id"], app + "/sp/AcmeProd")
        self.assertEqual(self.saml[0]["sp_metadata_uri"], app + "/md/AcmeProd")
        self.assertEqual(self.sign_in["idp_entity_id"], issuer + "/saml/AcmeStaff")
        self.assertEqual(self.sign_in["idp_metadata_uri"], issuer + "/md/AcmeStaff")
        self.assertEqual(self.sign_in["acs_location"], app + "/acs/AcmeProd")
        self.assertEqual(self.oidc_result["issuer"], issuer)
        for callback in self.registration["redirect_uris"]:
            self.assertEqual(urlsplit(callback).netloc, urlsplit(app).netloc)


if __name__ == "__main__":
    unittest.main()
