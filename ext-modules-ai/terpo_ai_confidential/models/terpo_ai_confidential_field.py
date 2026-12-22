from odoo import _, api, fields, models
from odoo.exceptions import ValidationError

from .common import (
    MODEL_MASK_PROFILES,
    POLICY_SELECTION,
    RELATION_POLICY_SELECTION,
    validate_custom_regex,
)


class TerpoAiConfidentialField(models.Model):
    _name = "terpo.ai.confidential.field"
    _description = "LLM Confidential Field Policy"
    _rec_name = "field_name"
    _order = "config_id, field_name"

    config_id = fields.Many2one(
        "terpo.ai.confidential",
        string="Configuration",
        required=True,
        ondelete="cascade",
        index=True,
    )
    model_id = fields.Many2one(
        related="config_id.model_id",
        string="Model",
        store=True,
        readonly=True,
        index=True,
    )
    field_id = fields.Many2one(
        "ir.model.fields",
        string="Field",
        required=True,
        ondelete="cascade",
        index=True,
        domain="[('model_id', '=', model_id)]",
        help="Field of the configured model for which an individual confidentiality policy is defined. "
        "A field policy overrides the model policy unless the model blocks the operation completely.",
    )
    field_name = fields.Char(
        related="field_id.name",
        store=True,
        readonly=True,
    )
    field_description = fields.Char(
        related="field_id.field_description",
        readonly=True,
    )
    ttype = fields.Char(
        string="Field Type",
        compute="_compute_ttype",
        readonly=True,
    )
    profile = fields.Selection(
        MODEL_MASK_PROFILES,
        string="Masking Profile",
        default="generic",
        required=True,
        help="Masking profile applied when this field is masked. It is selected per field type "
        "(email, phone, name, numbers, dates, binary or custom regex).",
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

    read_policy = fields.Selection(
        POLICY_SELECTION,
        string="Read Policy",
        default="inherit",
        required=True,
        help="Policy for reading this field through AI tools, prompt context and related record proxy. "
        "Inherit uses the model read policy. Binary and reference values remain omitted or restricted even when read is allowed.",
    )
    write_policy = fields.Selection(
        POLICY_SELECTION,
        string="Write Policy",
        default="inherit",
        required=True,
        help="Policy for creating or updating this field through AI tools. "
        "'Mask' is not allowed for write operations; use Allow or Block.",
    )
    search_policy = fields.Selection(
        POLICY_SELECTION,
        string="Search Policy",
        default="inherit",
        required=True,
        help="Policy for using this field in domains and filters. "
        "Inherit uses this field's read policy to prevent filtering leaks on masked fields.",
    )
    group_by_policy = fields.Selection(
        POLICY_SELECTION,
        string="Group By Policy",
        default="inherit",
        required=True,
        help="Policy for grouping records by this field in AI read_group calls. "
        "Inherit uses this field's read policy.",
    )
    sort_policy = fields.Selection(
        POLICY_SELECTION,
        string="Sort Policy",
        default="inherit",
        required=True,
        help="Policy for sorting by this field. Inherit uses this field's read policy "
        "to prevent ordering side-channel leaks on masked fields.",
    )
    aggregate_policy = fields.Selection(
        POLICY_SELECTION,
        string="Aggregate Policy",
        default="inherit",
        required=True,
        help="Policy for aggregating this field (sum, avg, count, etc.). "
        "Inherit uses this field's read policy.",
    )
    relation_policy = fields.Selection(
        RELATION_POLICY_SELECTION,
        string="Relation Policy",
        default="inherit",
        required=True,
        help="How related records are returned in sanitized payloads: Preserve sends sanitized records, "
        "Mask replaces them with a masked value, Omit removes them. Inherit uses the model Strict Relations setting.",
    )
    preserve_id = fields.Boolean(
        string="Preserve ID",
        default=True,
        help="Keep real record IDs for this relation. Disable to pseudonymize them per request.",
    )

    _sql_constraints = [
        (
            "unique_config_field",
            "UNIQUE(config_id, field_id)",
            "A confidentiality policy already exists for this field.",
        ),
    ]

    @api.depends("field_id", "field_id.ttype")
    def _compute_ttype(self):
        for record in self:
            record.ttype = record.field_id.ttype

    @api.constrains("config_id", "field_id")
    def _check_field_belongs_to_model(self):
        for record in self:
            if record.field_id.model_id != record.config_id.model_id:
                raise ValidationError(_("The selected field does not belong to the configured model."))

    @api.constrains("write_policy")
    def _check_write_policy(self):
        for record in self:
            if record.write_policy == "mask":
                raise ValidationError(
                    _("The 'mask' policy is not allowed for write operations on field '%s'.", record.field_name)
                )

    @api.constrains("profile", "field_id")
    def _check_profile_matches_field_type(self):
        allowed_by_type = {
            "integer": {"number_hidden", "number_range"},
            "float": {"number_hidden", "number_range"},
            "monetary": {"number_hidden", "number_range"},
            "date": {"date_year"},
            "datetime": {"date_year"},
            "binary": {"binary_omit"},
            "boolean": set(),
            "selection": set(),
            "char": {"email_full", "email_domain", "phone_last4", "name_initial"},
            "text": {"email_full", "email_domain", "phone_last4", "name_initial"},
            "html": {"email_full", "email_domain", "phone_last4", "name_initial"},
            "many2one": {"name_initial"},
            "one2many": {"name_initial"},
            "many2many": {"name_initial"},
            "reference": {"name_initial"},
        }
        for record in self:
            if not record.field_id or record.profile in ("generic", "custom_regex"):
                continue
            allowed = allowed_by_type.get(record.field_id.ttype)
            if allowed is not None and record.profile not in allowed:
                raise ValidationError(
                    _(
                        "Masking profile '%(profile)s' is not compatible with field '%(field)s' of type '%(type)s'.",
                        profile=record.profile,
                        field=record.field_name,
                        type=record.field_id.ttype,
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
            self._audit_field_change("field_config_create", record, list(vals.keys()))
        return records

    def write(self, vals):
        result = super().write(vals)
        self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
        for record in self:
            record._audit_field_change("field_config_write", record, list(vals.keys()))
        return result

    def unlink(self):
        info = [
            (
                record.config_id.model_id.model if record.config_id.model_id else None,
                record.field_name,
            )
            for record in self
        ]
        result = super().unlink()
        self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
        for model_name, field_name in info:
            self.env["terpo.ai.confidential.audit.service"].log(
                "allowed",
                model_name=model_name,
                operation="field_config_unlink",
                reason_code="configuration_changed",
                field_names=[field_name] if field_name else [],
                source="config",
                event_type="config",
            )
        return result

    def _audit_field_change(self, operation, record, field_names=None):
        self.env["terpo.ai.confidential.audit.service"].log(
            "allowed",
            model_name=record.config_id.model_id.model if record.config_id.model_id else None,
            operation=operation,
            reason_code="configuration_changed",
            field_names=[record.field_name] if record.field_name else (field_names or []),
            source="config",
            event_type="config",
        )
