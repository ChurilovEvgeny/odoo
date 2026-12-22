import re
from datetime import date, datetime
from decimal import Decimal, InvalidOperation

try:
    import regex as _regex_with_timeout
except ImportError:  # pragma: no cover - optional hardening dependency
    _regex_with_timeout = None

from odoo import _, api, models, tools

from ..common import (
    MAX_REGEX_INPUT_LENGTH,
    REASON_CODES,
    TerpoAiConfidentialityError,
    validate_custom_regex,
)


class TerpoAiConfidentialMaskingEngine(models.AbstractModel):
    _name = "terpo.ai.confidential.masking.engine"
    _description = "TERPO AI Typed Masking Engine"

    @api.model
    def validate_regex(self, pattern):
        """Validate a custom masking regex, raising a confidentiality error."""
        try:
            validate_custom_regex(pattern)
        except ValueError as error:
            raise TerpoAiConfidentialityError(
                str(error),
                reason_code=REASON_CODES["invalid_regex"],
            ) from error
        return True

    @api.model
    def mask_value(self, field, value, profile, regex=None, replacement=None):
        """Mask a scalar value according to its Odoo field type and profile."""
        if value is None or value is False:
            return value
        if profile == "binary_omit":
            return "[binary omitted]"

        field_type = field.type if field else "char"
        if field_type == "binary":
            return "[binary omitted]"
        if field_type in ("one2many", "many2many"):
            return "[restricted]"
        if field_type in ("many2one", "many2one_reference"):
            if isinstance(value, (list, tuple)) and len(value) == 2:
                return (value[0], self._mask_string(value[1], profile, regex, replacement))
            return "[restricted]" if not isinstance(value, (int, bool)) else "[restricted]"
        if field_type == "reference":
            return "[restricted]"
        if field_type in ("date", "datetime"):
            return self._mask_date(value, profile, regex, replacement)
        if field_type in ("integer", "float", "monetary"):
            return self._mask_number(value, profile, regex, replacement)
        if field_type == "boolean":
            return "***"
        if field_type == "selection":
            return "***"
        if field_type == "html":
            value = tools.html2plaintext(str(value))
        return self._mask_string(value, profile, regex, replacement)

    @api.model
    def mask_string(self, value, profile="generic", regex=None, replacement=None):
        """Mask a free-form string value using the requested profile."""
        if value is None or value is False:
            return value
        return self._mask_string(value, profile, regex, replacement)

    def _mask_string(self, value, profile, regex=None, replacement=None):
        if value is None or value is False:
            return value
        text = str(value)
        if len(text) > MAX_REGEX_INPUT_LENGTH and profile == "custom_regex":
            raise TerpoAiConfidentialityError(
                _("The value is too long for custom regex masking."),
                reason_code=REASON_CODES["limit_exceeded"],
            )
        if profile == "email_full":
            return self._generic_mask(text)
        if profile == "email_domain":
            if "@" in text:
                local, domain = text.rsplit("@", 1)
                local_mask = (local[0] + "***") if local else "***"
                return f"{local_mask}@{domain}"
            return self._generic_mask(text)
        if profile == "phone_last4":
            if sum(1 for char in text if char.isdigit()) <= 4:
                return "".join("*" if char.isdigit() else char for char in text)
            return re.sub(r"\d(?=(?:\D*\d){4})", "*", text)
        if profile == "name_initial":
            return " ".join((part[0] + "***") if part else part for part in text.split(" "))
        if profile == "number_range":
            return self._mask_number(text, profile, regex, replacement)
        if profile == "date_year":
            return self._mask_date(text, profile, regex, replacement)
        if profile == "custom_regex":
            return self._mask_custom_regex(text, regex, replacement)
        return self._generic_mask(text)

    def _mask_custom_regex(self, text, regex, replacement):
        if not regex:
            raise TerpoAiConfidentialityError(
                _("A masking regex is required for the custom regex profile."),
                reason_code=REASON_CODES["invalid_regex"],
            )
        self.validate_regex(regex)
        if len(text) > MAX_REGEX_INPUT_LENGTH:
            raise TerpoAiConfidentialityError(
                _("The value is too long for custom regex masking."),
                reason_code=REASON_CODES["limit_exceeded"],
            )
        replacement = replacement or "***"
        try:
            if _regex_with_timeout is not None:
                masked, count = _regex_with_timeout.subn(
                    regex, replacement, text, timeout=0.05
                )
            else:
                masked, count = re.subn(regex, replacement, text)
        except (re.error, TimeoutError) as error:
            raise TerpoAiConfidentialityError(
                _("Masking failed: %s", error),
                reason_code=REASON_CODES["invalid_regex"],
            ) from error
        except Exception as error:
            if error.__class__.__name__ == "TimeoutError":
                raise TerpoAiConfidentialityError(
                    _("Masking regex timed out."),
                    reason_code=REASON_CODES["invalid_regex"],
                ) from error
            raise
        if not count:
            # A mismatching custom regex must not silently return raw values.
            return "***"
        return masked

    def _generic_mask(self, text):
        if len(text) <= 4:
            return "*" * len(text)
        return f"{text[0]}{'*' * (len(text) - 2)}{text[-1]}"

    def _mask_date(self, value, profile, regex=None, replacement=None):
        if profile == "custom_regex":
            return self._mask_custom_regex(str(value), regex, replacement)
        if isinstance(value, (date, datetime)):
            return value.strftime("%Y-**-**")
        text = str(value)
        if len(text) >= 4 and text[:4].isdigit():
            return f"{text[:4]}-**-**"
        return self._generic_mask(text)

    def _mask_number(self, value, profile, regex=None, replacement=None):
        if profile == "custom_regex":
            return self._mask_custom_regex(str(value), regex, replacement)
        if profile != "number_range":
            return "***"
        try:
            number = Decimal(str(value))
        except (InvalidOperation, TypeError, ValueError):
            return self._generic_mask(str(value))
        if not number.is_finite():
            return "***"
        if number == 0:
            return "0"
        sign = "-" if number < 0 else ""
        abs_number = abs(number)
        try:
            magnitude = Decimal(1).scaleb(abs_number.adjusted())
        except (InvalidOperation, ValueError):
            return "***"
        lower = magnitude
        upper = magnitude * 10
        def _fmt(item):
            text = format(item.normalize(), "f")
            return text.rstrip("0").rstrip(".") if "." in text else text
        return f"{sign}{_fmt(lower)}-{_fmt(upper)}"
