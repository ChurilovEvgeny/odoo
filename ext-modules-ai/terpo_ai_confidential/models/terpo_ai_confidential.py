from odoo import _, api, fields, models
from odoo.exceptions import ValidationError

from .common import (
    MODEL_MASK_PROFILES,
    POLICY_SELECTION,
    validate_custom_regex,
)


class TerpoAiConfidential(models.Model):
    _name = "terpo.ai.confidential"
    _description = "LLM Confidentiality Configuration"
    _rec_name = "name"
    _order = "model_id"
    _rec_names_search = ["model_id.name", "model_id.model"]

    name = fields.Char(
        string="Configuration",
        compute="_compute_name",
        readonly=True,
    )
    model_id = fields.Many2one(
        "ir.model",
        string="Model",
        required=True,
        ondelete="cascade",
        index=True,
    )
    profile = fields.Selection(
        MODEL_MASK_PROFILES,
        string="Masking Profile",
        default="generic",
        required=True,
        help="Default masking profile applied to the fields of this model.",
    )
    regex = fields.Char(
        string="Masking Regex",
        help="Regular expression used when the masking profile is 'Custom Regular Expression'.",
    )
    replacement = fields.Char(
        string="Masking Replacement",
        default="***",
        help="Replacement string for the custom regular expression.",
    )
    note = fields.Text(
        string="Confidentiality Note",
        help="Optional reason or comment for audit purposes.",
    )

    # New centralized policy fields.
    default_policy = fields.Selection(
        POLICY_SELECTION,
        string="Default Policy",
        default="inherit",
        required=True,
        help="Fallback policy for operations that inherit their setting. "
        "When set to inherit, the global default model policy is used.",
    )
    read_policy = fields.Selection(
        POLICY_SELECTION,
        string="Read Policy",
        default="inherit",
        required=True,
    )
    create_policy = fields.Selection(
        POLICY_SELECTION,
        string="Create Policy",
        default="inherit",
        required=True,
    )
    write_policy = fields.Selection(
        POLICY_SELECTION,
        string="Write Policy",
        default="inherit",
        required=True,
    )
    unlink_policy = fields.Selection(
        POLICY_SELECTION,
        string="Unlink Policy",
        default="inherit",
        required=True,
    )
    allow_inspection = fields.Boolean(
        string="Allow Inspection",
        default=True,
        help="Allow the AI model inspector to inspect this model metadata.",
    )
    allow_method_execution = fields.Boolean(
        string="Allow Method Execution",
        default=False,
        help="Allow the model method executor tool on this model "
        "(still restricted by the tool method allowlist).",
    )
    strict_relations = fields.Boolean(
        string="Strict Relations",
        default=False,
        help="Omit related records from LLM payloads unless explicitly preserved.",
    )
    preserve_record_ids = fields.Boolean(
        string="Preserve Record IDs",
        default=True,
        help="Send real record IDs to the LLM. Disable to use request-scoped pseudonyms.",
    )
    allow_group_ids = fields.Many2many(
        "res.groups",
        "terpo_ai_confidential_group_rel",
        "config_id",
        "group_id",
        string="Allowed Groups",
        help="If set, only users in these groups may access the model through AI.",
    )

    security_warnings = fields.Text(
        string="Security Warnings",
        compute="_compute_security_warnings",
    )

    field_ids = fields.One2many(
        "terpo.ai.confidential.field",
        "config_id",
        string="Fields",
        help="Field-level policies that strengthen or refine the model policy.",
    )
    field_count = fields.Integer(
        string="Field Count",
        compute="_compute_field_count",
    )

    _sql_constraints = [
        (
            "unique_model",
            "UNIQUE(model_id)",
            "A confidentiality configuration already exists for this model.",
        ),
    ]

    @api.depends("field_ids")
    def _compute_field_count(self):
        for record in self:
            record.field_count = len(record.field_ids)

    @api.depends(
        "read_policy",
        "create_policy",
        "write_policy",
        "unlink_policy",
        "default_policy",
        "profile",
        "regex",
        "strict_relations",
        "preserve_record_ids",
        "allow_inspection",
        "allow_method_execution",
    )
    def _compute_security_warnings(self):
        for record in self:
            warnings = []
            if record.profile == "custom_regex":
                warnings.append(
                    _("Custom regular expressions are restricted; prefer built-in masking profiles.")
                )
            if not record.strict_relations:
                warnings.append(
                    _("Strict relations are disabled: related records may be preserved according to field policies.")
                )
            if record.allow_method_execution:
                warnings.append(
                    _("Method execution is allowed; only explicitly allowlisted methods are executed.")
                )
            if not record.allow_inspection:
                warnings.append(_("Metadata inspection is disabled for this model."))
            if record.default_policy == "mask":
                warnings.append(
                    _("Default 'mask' policy cannot be inherited by write operations; explicit policies are required.")
                )
            record.security_warnings = "\n".join(warnings) if warnings else False

    @api.depends("model_id", "model_id.name", "model_id.model")
    @api.depends_context("lang")
    def _compute_name(self):
        for record in self:
            if record.model_id:
                model_name = record.model_id.name or record.model_id.model
                record.name = f"{model_name} ({record.model_id.model})"
            else:
                record.name = _("New Confidentiality Configuration")

    @api.constrains("model_id")
    def _check_model_change_with_fields(self):
        for record in self:
            wrong_fields = record.field_ids.filtered(
                lambda line, model=record.model_id: line.field_id.model_id != model
            )
            if wrong_fields:
                raise ValidationError(
                    _(
                        "The configuration already contains fields from another "
                        "model. Remove them before changing the model."
                    )
                )

    @api.constrains("create_policy", "write_policy", "unlink_policy", "default_policy")
    def _check_write_mask_policy(self):
        for record in self:
            for op_name in ("create_policy", "write_policy", "unlink_policy"):
                value = record[op_name]
                if value == "mask":
                    raise ValidationError(
                        _("The 'mask' policy is not allowed for operation '%s'.", op_name)
                    )
                if value == "inherit" and record.default_policy == "mask":
                    raise ValidationError(
                        _(
                            "The 'mask' default policy cannot be inherited by operation '%s'. "
                            "Configure an explicit allow or block policy for write operations.",
                            op_name,
                        )
                    )

    @api.constrains("profile", "regex")
    def _check_custom_regex(self):
        for record in self:
            if record.profile != "custom_regex":
                continue
            if not record.regex:
                raise ValidationError(_("A masking regex is required for the custom regex profile."))
            try:
                validate_custom_regex(record.regex)
            except ValueError as error:
                raise ValidationError(_("Invalid masking regex: %(error)s", error=error)) from error

    @api.model_create_multi
    def create(self, vals_list):
        records = super().create(vals_list)
        self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
        for record, vals in zip(records, vals_list):
            self._audit_config_change("config_create", record, list(vals.keys()))
        return records

    def write(self, vals):
        result = super().write(vals)
        if any(
            key in vals
            for key in (
                "profile",
                "regex",
                "replacement",
                "default_policy",
                "read_policy",
                "create_policy",
                "write_policy",
                "unlink_policy",
                "allow_inspection",
                "allow_method_execution",
                "strict_relations",
                "preserve_record_ids",
                "allow_group_ids",
            )
        ):
            self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
            for record in self:
                record._audit_config_change("config_write", record, list(vals.keys()))
        return result

    def unlink(self):
        records_info = [
            (record.model_id.model if record.model_id else None, record.id) for record in self
        ]
        result = super().unlink()
        self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
        for model_name, _record_id in records_info:
            self.env["terpo.ai.confidential.audit.service"].log(
                "allowed",
                model_name=model_name,
                operation="config_unlink",
                reason_code="configuration_changed",
                source="config",
                event_type="config",
            )
        return result

    def _audit_config_change(self, operation, record, field_names=None):
        self.env["terpo.ai.confidential.audit.service"].log(
            "allowed",
            model_name=record.model_id.model if record.model_id else None,
            operation=operation,
            reason_code="configuration_changed",
            field_names=field_names or [],
            source="config",
            policy_version=str(record.write_date or ""),
            event_type="config",
        )
