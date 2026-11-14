"""Which field a login form uses as the identity slot.

The slot was chosen as "the first text input", and only fell back to a known
identity name when the form had none. So a login page with a search box above
the username sent the search term as the username, and the site answered
"invalid credentials" — a failure that looks like a rejected login, not a
misread form. The allowlist itself was also too narrow: Tomcat posts
`j_username`, WordPress `user_login`, and several frameworks wrap the field as
`user[login]` or `session[username_or_email]`.

Both halves are pinned here. This is a scope correction, not a new capability:
the tool still sends exactly one credential POST.
"""

import unittest

from app import authlogin


def _form(inner: str):
    forms = authlogin.parse_forms(
        f"<form method='post' action='/login'>{inner}</form>", "http://t/login")
    return authlogin._credential_form(forms, None, None)


class IdentitySlotTests(unittest.TestCase):
    def test_a_search_box_does_not_steal_the_username_slot(self):
        form, user, slot = _form(
            "<input type='text' name='search'>"
            "<input type='text' name='j_username'>"
            "<input type='password' name='j_password'>")
        self.assertIsNotNone(form)
        self.assertEqual(user["name"], "j_username")
        self.assertEqual(slot["name"], "j_password")

    def test_tomcat_and_wordpress_names_are_recognised(self):
        for name in ("j_username", "user_login", "userid", "login_name",
                     "emailaddress", "username_or_email"):
            with self.subTest(name=name):
                form, user, _ = _form(
                    f"<input type='text' name='{name}'>"
                    "<input type='password' name='p'>")
                self.assertIsNotNone(form)
                self.assertEqual(user["name"], name)

    def test_framework_wrapped_names_are_unwrapped(self):
        for raw, expected in (("user[login]", "user[login]"),
                              ("session[username_or_email]",
                               "session[username_or_email]"),
                              ("account.email", "account.email")):
            with self.subTest(raw=raw):
                form, user, _ = _form(
                    f"<input type='text' name='{raw}'>"
                    "<input type='password' name='p'>")
                self.assertIsNotNone(form)
                self.assertEqual(user["name"], expected)

    def test_a_wrapped_name_wins_over_a_preceding_text_field(self):
        # The regex half only matters when something else could be chosen
        # first; without this case the wrapper tests above pass on the old code
        # because a single text field was picked anyway.
        for raw in ("user[login]", "session[username_or_email]"):
            with self.subTest(raw=raw):
                form, user, _ = _form(
                    "<input type='text' name='q'>"
                    f"<input type='text' name='{raw}'>"
                    "<input type='password' name='p'>")
                self.assertIsNotNone(form)
                self.assertEqual(user["name"], raw)

    def test_an_unknown_single_text_field_still_works(self):
        # The fallback must survive: a form with one oddly-named text field is
        # still a credential form, and refusing it would be a regression.
        form, user, _ = _form(
            "<input type='text' name='q'>"
            "<input type='password' name='p'>")
        self.assertIsNotNone(form)
        self.assertEqual(user["name"], "q")

    def test_a_change_password_form_is_still_refused(self):
        form, _, _ = _form(
            "<input type='text' name='username'>"
            "<input type='password' name='password_new'>"
            "<input type='password' name='password_conf'>")
        self.assertIsNone(form)

    def test_hidden_state_is_never_chosen_as_the_identity(self):
        form, user, _ = _form(
            "<input type='hidden' name='user'>"
            "<input type='text' name='login'>"
            "<input type='password' name='p'>")
        self.assertIsNotNone(form)
        self.assertEqual(user["name"], "login")


if __name__ == "__main__":
    unittest.main()
