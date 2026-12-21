from types import SimpleNamespace
from unittest import TestCase, main
from unittest.mock import patch

from cscs_login import CONSENT, REALM, CscsLogin
from switch_login import SwitchLogin, totp


class CscsConsentTests(TestCase):
    def test_submits_the_current_keycloakify_consent(self):
        login = self.page(CONSENT + "?client_id=authx-cli")
        with patch.object(login, "request") as request:
            login.accept_consent()
        request.assert_called_once_with(
            "POST", CONSENT + "?client_id=authx-cli", {"code": "test-code", "accept": "Yes"}
        )

    def test_refuses_consent_for_another_client_or_host(self):
        for target in (CONSENT + "?client_id=waldur", "https://other.example/consent?client_id=authx-cli"):
            with self.subTest(target=target):
                login = self.page(target)
                with patch.object(login, "request") as request:
                    with self.assertRaisesRegex(RuntimeError, "CSCS SSH CLI"):
                        login.accept_consent()
                request.assert_not_called()

    def test_accepts_a_second_page_id_next_to_the_template_name(self):
        # Since November 2026 the CSCS page also carries "pageId": "login-oauth-grant" inside kcContext.
        login = self.page(CONSENT + "?client_id=authx-cli", extra='"pageId": "login-oauth-grant",')
        with patch.object(login, "request") as request:
            login.accept_consent()
        request.assert_called_once_with(
            "POST", CONSENT + "?client_id=authx-cli", {"code": "test-code", "accept": "Yes"}
        )

    def test_refuses_a_page_that_is_not_the_consent(self):
        login = self.page(CONSENT + "?client_id=authx-cli", page_id="login-update-profile.ftl")
        with patch.object(login, "request") as request:
            with self.assertRaisesRegex(RuntimeError, "approval page did not load"):
                login.accept_consent()
        request.assert_not_called()

    @staticmethod
    def page(action, page_id="login-oauth-grant.ftl", extra=""):
        login = CscsLogin()
        escaped_action = action.replace("/", r"\/")
        login.page = SimpleNamespace(
            url=REALM + "/login-actions/required-action",
            text=f'''
                <script>
                const kcContext = {{
                    {extra}
                    "url": {{ "oauthAction": "{escaped_action}" }},
                    "oauth": {{ "code": "test-code" }}
                }};
                kcContext.pageId = "{page_id}";
                </script>
            ''',
        )
        return login


class SwitchLoginTests(TestCase):
    def test_generates_a_six_digit_totp(self):
        # The six-digit suffix of the RFC 6238 SHA-1 test at t=59.
        self.assertEqual(totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", now=59), "287082")

    def test_never_forwards_switch_credentials_to_cscs(self):
        login = SwitchLogin()
        redirect = SimpleNamespace(status_code=307, headers={"Location": REALM + "/device"})
        with patch.object(login.session, "request", return_value=redirect) as request:
            with self.assertRaisesRegex(RuntimeError, "credentials require"):
                login.request("POST", "https://login.eduid.ch/login", {"j_password": "test-password"})
        self.assertEqual(request.call_count, 1)

    def test_accepts_the_switch_data_release_for_cscs_only(self):
        url = "https://login.eduid.ch/idp/profile/oidc/authorize?execution=e1s4"
        html = """<p>The service\n <b>{name}</b>\n with Switch edu-ID is requesting the following permissions:</p>
            <form id="consent-form" action="/idp/profile/oidc/authorize?execution=e1s4" method="post">
            <input type="hidden" name="_shib_idp_consentIds" value="a"><input type="hidden" name="_shib_idp_consentIds" value="b">
            <button type="submit" name="_eventId_proceed" value="Accept">Accept</button>
            <button type="submit" name="_eventId_AttributeReleaseRejected" value="Reject">Reject</button></form>"""
        login = SwitchLogin()
        login.page = SimpleNamespace(url=url, text=html.format(name="CSCS"))
        with patch.object(login, "request") as request:
            login.release_attributes(login.document().select_one("form"))
        request.assert_called_once_with("POST", url, [
            ("_shib_idp_consentIds", "a"), ("_shib_idp_consentIds", "b"), ("_eventId_proceed", "Accept")])

        login.page = SimpleNamespace(url=url, text=html.format(name="Other"))
        with patch.object(login, "request") as request:
            with self.assertRaisesRegex(RuntimeError, "not for CSCS"):
                login.release_attributes(login.document().select_one("form"))
        request.assert_not_called()


if __name__ == "__main__":
    main()
