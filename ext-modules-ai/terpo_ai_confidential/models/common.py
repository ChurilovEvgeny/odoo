import re

from odoo.addons.terpo_ai.models.ai_security import TerpoAiSecurityError


POLICY_SELECTION = [
    ("inherit", "Inherit"),
    ("allow", "Allow"),
    ("mask", "Mask"),
    ("block", "Block"),
]

RELATION_POLICY_SELECTION = [
    ("inherit", "Inherit"),
    ("preserve", "Preserve"),
    ("mask", "Mask"),
    ("omit", "Omit"),
]

TOOL_MODE_SELECTION = [
    ("declarative", "Declarative"),
    ("restricted", "Restricted"),
    ("trusted", "Trusted"),
]

TOOL_STATE_SELECTION = [
    ("unconfigured", "Unconfigured"),
    ("configured", "Configured"),
]

OPERATION_SELECTION = [
    ("read", "Read"),
    ("create", "Create"),
    ("write", "Write"),
    ("unlink", "Unlink"),
    ("search", "Search"),
    ("group_by", "Group By"),
    ("sort", "Sort"),
    ("aggregate", "Aggregate"),
    ("inspection", "Inspection"),
    ("method_execution", "Method Execution"),
    ("relation", "Relation"),
]

WRITE_OPERATIONS = frozenset({"create", "write", "unlink"})

MODEL_MASK_PROFILES = [
    ("generic", "Generic"),
    ("email_full", "Email (full)"),
    ("email_domain", "Email (keep domain)"),
    ("phone_last4", "Phone (keep last 4 digits)"),
    ("name_initial", "Name (keep initials)"),
    ("number_hidden", "Number (hide)"),
    ("number_range", "Number (range)"),
    ("date_year", "Date (keep year)"),
    ("binary_omit", "Binary (omit)"),
    ("custom_regex", "Custom Regular Expression"),
]

MAX_DEPTH = 8
MAX_ITEMS = 1000
MAX_STRING_LENGTH = 100_000
MAX_PAYLOAD_SIZE = 2_000_000
MAX_REGEX_LENGTH = 256
MAX_REGEX_INPUT_LENGTH = 10_000

GLOBAL_DEFAULT_POLICY_PARAM = "terpo_ai_confidential.default_model_policy"
STRICT_CUSTOM_TOOLS_PARAM = "terpo_ai_confidential.strict_custom_tools"

REASON_CODES = {
    "tool_not_declared": "tool_not_declared",
    "tool_unconfigured": "tool_unconfigured",
    "tool_blocked": "tool_blocked",
    "tool_model_denied": "tool_model_denied",
    "tool_operation_denied": "tool_operation_denied",
    "tool_field_denied": "tool_field_denied",
    "trusted_not_approved": "trusted_not_approved",
    "model_blocked": "model_blocked",
    "operation_blocked": "operation_blocked",
    "field_blocked": "field_blocked",
    "field_write_masked": "field_write_masked",
    "related_model_blocked": "related_model_blocked",
    "relation_omitted": "relation_omitted",
    "group_restricted": "group_restricted",
    "unknown_model": "unknown_model",
    "unknown_field": "unknown_field",
    "unknown_method": "unknown_method",
    "unknown_schema": "unknown_schema",
    "invalid_domain": "invalid_domain",
    "invalid_domain_field": "invalid_domain_field",
    "invalid_order": "invalid_order",
    "invalid_group_by": "invalid_group_by",
    "invalid_aggregate": "invalid_aggregate",
    "invalid_relation_command": "invalid_relation_command",
    "limit_exceeded": "limit_exceeded",
    "invalid_regex": "invalid_regex",
    "inspection_denied": "inspection_denied",
    "method_execution_denied": "method_execution_denied",
    "unknown_implementation": "unknown_implementation",
    "invalid_tool_parameters": "invalid_tool_parameters",
    "sanitization_failed": "sanitization_failed",
    "configuration_changed": "configuration_changed",
    "retention_applied": "retention_applied",
    "tool_execution_denied": "tool_execution_denied",
}


class TerpoAiConfidentialityError(TerpoAiSecurityError):
    """Fail-closed confidentiality error carrying a stable machine reason code."""

    def __init__(self, message, reason_code="sanitization_failed", details=None):
        super().__init__(
            message,
            reason_code=reason_code or "sanitization_failed",
            details=details or {},
        )


def validate_custom_regex(pattern):
    """Validate a user supplied regex and reject common ReDoS constructs."""
    if not isinstance(pattern, str) or not pattern:
        raise ValueError("A masking regex is required.")
    if len(pattern) > MAX_REGEX_LENGTH:
        raise ValueError("The masking regex is too long (maximum %s characters)." % MAX_REGEX_LENGTH)
    forbidden = (
        r"\([^()]*[+*][^()]*\)\s*[+*{]",
        r"\[[^\]]*\]\s*[+*]\s*[+*]",
        r"\([^()]*\|[^()]*\)\s*[+*{]",
        r"(\.\*){2,}",
        r"(\.\+){2,}",
        r"\\[1-9]",
    )
    for expression in forbidden:
        if re.search(expression, pattern):
            raise ValueError("The masking regex contains an unsafe construct.")
    try:
        re.compile(pattern)
    except re.error as error:
        raise ValueError("Invalid masking regex: %s" % error) from error
