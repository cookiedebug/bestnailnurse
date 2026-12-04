import unittest
from unittest.mock import patch

from email_validator import EmailUndeliverableError

import contact_checks
from contact_checks import ContactCheckError, normalize_email, normalize_phone


class PhoneCheckTests(unittest.TestCase):
    def test_ghana_mobile_numbers_are_accepted_and_formatted(self):
        self.assertEqual(normalize_phone("0241234567"), "+233 24 123 4567")
        self.assertEqual(normalize_phone("024 123 4567"), "+233 24 123 4567")
        self.assertEqual(normalize_phone("+233 53 927 4008"), "+233 53 927 4008")
        self.assertEqual(normalize_phone("0539274008"), "+233 53 927 4008")

    def test_foreign_mobile_numbers_are_accepted(self):
        self.assertEqual(normalize_phone("+44 7911 123456"), "+44 7911 123456")

    def test_impossible_numbers_are_rejected(self):
        for value in ("0000000000", "0123456789", "024123", "02412345678", "hello", "", "0991234567"):
            with self.subTest(value=value), self.assertRaises(ContactCheckError):
                normalize_phone(value)

    def test_made_up_patterns_are_rejected(self):
        for value in ("0241111111", "0550000000", "0241234567890"):
            with self.subTest(value=value), self.assertRaises(ContactCheckError):
                normalize_phone(value)


class EmailCheckTests(unittest.TestCase):
    def test_valid_address_is_cleaned(self):
        self.assertEqual(normalize_email("  Ama@Example.com ", check_dns=False), "ama@example.com")

    def test_bad_syntax_is_rejected(self):
        for value in ("ama", "ama@", "@gmail.com", "ama@gmail", "ama @gmail.com", "ama@@gmail.com"):
            with self.subTest(value=value), self.assertRaises(ContactCheckError):
                normalize_email(value, check_dns=False)

    def test_common_typos_suggest_the_right_domain(self):
        with self.assertRaises(ContactCheckError) as caught:
            normalize_email("ama@gmial.com", check_dns=False)
        self.assertIn("ama@gmail.com", str(caught.exception))

    def test_real_lookalike_domains_are_not_treated_as_typos(self):
        for value in ("ama@ymail.com", "ama@mail.com", "ama@live.com"):
            with self.subTest(value=value):
                self.assertEqual(normalize_email(value, check_dns=False), value)

    def test_throwaway_inboxes_are_rejected(self):
        with self.assertRaises(ContactCheckError):
            normalize_email("ama@mailinator.com", check_dns=False)

    def test_domain_that_cannot_receive_mail_is_rejected(self):
        real = contact_checks.validate_email

        def fake(email, **kwargs):
            if kwargs.get("check_deliverability"):
                raise EmailUndeliverableError("The domain name nosuchdomain.test does not exist.")
            return real(email, **kwargs)

        with patch.object(contact_checks, "validate_email", side_effect=fake):
            with self.assertRaises(ContactCheckError):
                normalize_email("ama@nosuchdomain.com", check_dns=True)

    def test_dns_trouble_does_not_block_signup(self):
        real = contact_checks.validate_email

        def fake(email, **kwargs):
            if kwargs.get("check_deliverability"):
                raise EmailUndeliverableError(
                    "There was an error while checking if the domain name in the email address is deliverable: boom"
                )
            return real(email, **kwargs)

        with patch.object(contact_checks, "validate_email", side_effect=fake):
            self.assertEqual(normalize_email("ama@gmail.com", check_dns=True), "ama@gmail.com")


if __name__ == "__main__":
    unittest.main()
