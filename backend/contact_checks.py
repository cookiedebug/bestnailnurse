"""Checks that catch mistyped or made-up phone numbers and email addresses at sign-up.

These checks catch typos, impossible numbers and email domains that cannot
receive mail. They cannot prove that a real-looking number or address belongs
to the person signing up; that needs a confirmation link or an SMS code.
"""

from __future__ import annotations

import phonenumbers
from email_validator import EmailNotValidError, EmailUndeliverableError, validate_email
from phonenumbers import NumberParseException, PhoneNumberFormat, PhoneNumberType

DEFAULT_PHONE_REGION = "GH"
EMAIL_DNS_TIMEOUT_SECONDS = 3

# Numbers that can receive a call or text. Pure landlines are refused because the
# studio needs to reach clients on their phones.
_ALLOWED_PHONE_TYPES = {
    PhoneNumberType.MOBILE,
    PhoneNumberType.FIXED_LINE_OR_MOBILE,
}

# Exact misspellings of common providers. Only exact matches are corrected, so
# real domains such as ymail.com, mail.com or live.com are never flagged.
_EMAIL_DOMAIN_TYPOS = {
    "gmial.com": "gmail.com",
    "gmal.com": "gmail.com",
    "gmaill.com": "gmail.com",
    "gamil.com": "gmail.com",
    "gnail.com": "gmail.com",
    "gmai.com": "gmail.com",
    "gmail.co": "gmail.com",
    "gmail.con": "gmail.com",
    "gmail.cm": "gmail.com",
    "gmail.om": "gmail.com",
    "yaho.com": "yahoo.com",
    "yahooo.com": "yahoo.com",
    "yahoo.con": "yahoo.com",
    "yahoo.cm": "yahoo.com",
    "hotmial.com": "hotmail.com",
    "hotmal.com": "hotmail.com",
    "hotmail.con": "hotmail.com",
    "hotmail.co": "hotmail.com",
    "outlok.com": "outlook.com",
    "outllok.com": "outlook.com",
    "outlook.con": "outlook.com",
    "iclod.com": "icloud.com",
    "icloud.con": "icloud.com",
}

# Common throwaway inboxes. This list is partial by nature.
_DISPOSABLE_EMAIL_DOMAINS = {
    "10minutemail.com",
    "dispostable.com",
    "emailondeck.com",
    "fakeinbox.com",
    "getnada.com",
    "guerrillamail.com",
    "guerrillamail.net",
    "maildrop.cc",
    "mailinator.com",
    "mailnesia.com",
    "mintemail.com",
    "mohmal.com",
    "moakt.com",
    "sharklasers.com",
    "tempail.com",
    "temp-mail.org",
    "tempmail.com",
    "throwawaymail.com",
    "trashmail.com",
    "yopmail.com",
}

# Only these definite answers reject an address. Timeouts or resolver trouble let
# it through, so a slow DNS server never blocks a real customer.
_DEFINITE_UNDELIVERABLE = (
    "does not exist",
    "does not accept email",
    "does not send email",
)


class ContactCheckError(ValueError):
    """Raised with a message that can be shown to the person signing up."""


def normalize_phone(raw: str, region: str = DEFAULT_PHONE_REGION) -> str:
    """Return the number in international format, or raise ContactCheckError."""
    text = raw.strip()
    if not text:
        raise ContactCheckError("Enter your phone number.")
    try:
        number = phonenumbers.parse(text, region)
    except NumberParseException:
        raise ContactCheckError("Enter a valid phone number, for example 024 123 4567.") from None
    if not phonenumbers.is_valid_number(number):
        raise ContactCheckError(
            "That phone number doesn't exist. Check the digits, for example 024 123 4567."
        )
    if phonenumbers.number_type(number) not in _ALLOWED_PHONE_TYPES:
        raise ContactCheckError("Enter a mobile number we can call or text.")
    if _looks_made_up(str(number.national_number)):
        raise ContactCheckError("That phone number looks made up. Enter your real number.")
    return phonenumbers.format_number(number, PhoneNumberFormat.INTERNATIONAL)


def _looks_made_up(national_digits: str) -> bool:
    # Only the obvious filler pattern (024 111 1111). Sequences such as
    # 024 123 4567 can belong to real people, so they are allowed.
    subscriber = national_digits[-7:]
    return len(set(subscriber)) == 1


def normalize_email(raw: str, check_dns: bool = True) -> str:
    """Return the cleaned address, or raise ContactCheckError."""
    text = raw.strip()
    try:
        result = validate_email(
            text,
            check_deliverability=False,
            allow_smtputf8=False,
        )
    except EmailNotValidError:
        raise ContactCheckError("Enter a valid email address.") from None

    local_part = result.local_part
    domain = result.ascii_domain.lower()
    if domain in _EMAIL_DOMAIN_TYPOS:
        raise ContactCheckError(f"Did you mean {local_part}@{_EMAIL_DOMAIN_TYPOS[domain]}?")
    if domain in _DISPOSABLE_EMAIL_DOMAINS:
        raise ContactCheckError("Please use your own email address, not a temporary inbox.")

    if check_dns:
        try:
            validate_email(
                text,
                check_deliverability=True,
                allow_smtputf8=False,
                timeout=EMAIL_DNS_TIMEOUT_SECONDS,
            )
        except EmailUndeliverableError as error:
            if any(reason in str(error) for reason in _DEFINITE_UNDELIVERABLE):
                raise ContactCheckError(
                    f"{domain} can't receive email. Check the spelling of your email address."
                ) from None
        except EmailNotValidError:
            raise ContactCheckError("Enter a valid email address.") from None

    return f"{local_part}@{domain}".lower()
