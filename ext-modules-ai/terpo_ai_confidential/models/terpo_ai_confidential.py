import re

from odoo import _, api, fields, models
from odoo.exceptions import ValidationError

from .common import MODEL_MASK_PROFILES, MODEL_POLICIES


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
    confidential = fields.Boolean(
        string="Confidential for AI",
        help="If enabled, the model-level policy is applied to every field " "that does not have its own field policy.",
    )
    policy = fields.Selection(
        MODEL_POLICIES,
        string="AI Access Policy",
        default="block",
        required=True,
        help="Block denies all AI access to the model. Mask hides field values " "using the configured masking profile.",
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
            wrong_fields = record.field_ids.filtered(lambda line, model=record.model_id: line.field_id.model_id != model)
            if wrong_fields:
                raise ValidationError(
                    _(
                        "The configuration already contains fields from another "
                        "model. Remove them before changing the model."
                    )
                )

    @api.constrains("confidential", "policy", "profile", "regex")
    def _check_mask_config(self):
        for record in self:
            if not record.confidential or record.policy != "mask":
                continue
            if record.profile != "custom_regex":
                continue
            if not record.regex:
                raise ValidationError(_("A masking regex is required for the custom regex profile."))
            try:
                re.compile(record.regex)
            except re.error as error:
                raise ValidationError(_("Invalid masking regex: %(error)s", error=error)) from error
