import re

from odoo import _, api, fields, models
from odoo.exceptions import ValidationError

from .common import MODEL_MASK_PROFILES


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
    policy = fields.Selection(
        [
            ("block", "Block"),
            ("mask", "Mask"),
        ],
        string="AI Access Policy",
        default="mask",
        required=True,
        help="Block hides the field completely. Mask hides its value.",
    )
    profile = fields.Selection(
        MODEL_MASK_PROFILES,
        string="Masking Profile",
        default="generic",
        required=True,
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

    _sql_constraints = [
        (
            "unique_config_field",
            "UNIQUE(config_id, field_id)",
            "A confidentiality policy already exists for this field.",
        ),
    ]

    def _compute_ttype(self):
        for record in self:
            record.ttype = record.field_id.ttype

    @api.constrains("config_id", "field_id")
    def _check_field_belongs_to_model(self):
        for record in self:
            if record.field_id.model_id != record.config_id.model_id:
                raise ValidationError(
                    _("The selected field does not belong to the configured model.")
                )

    @api.constrains("policy", "profile", "regex")
    def _check_mask_config(self):
        for record in self:
            if record.policy != "mask" or record.profile != "custom_regex":
                continue
            if not record.regex:
                raise ValidationError(
                    _("A masking regex is required for the custom regex profile.")
                )
            try:
                re.compile(record.regex)
            except re.error as error:
                raise ValidationError(
                    _("Invalid masking regex: %(error)s", error=error)
                ) from error
