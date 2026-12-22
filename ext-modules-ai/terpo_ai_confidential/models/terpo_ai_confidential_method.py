from odoo import _, api, fields, models
from odoo.exceptions import ValidationError


class TerpoAiConfidentialMethod(models.Model):
    _name = "terpo.ai.confidential.method"
    _description = "Allowed AI Model Method"
    _rec_name = "name"
    _order = "model_id, name"

    name = fields.Char(
        string="Method",
        required=True,
        index=True,
        help="Technical name of a public model method that may be called by the AI method executor.",
    )
    tool_id = fields.Many2one(
        "terpo.ai.tool",
        string="Tool",
        ondelete="cascade",
        index=True,
    )
    config_id = fields.Many2one(
        "terpo.ai.confidential",
        string="Confidentiality Configuration",
        ondelete="cascade",
        index=True,
    )
    model_id = fields.Many2one(
        "ir.model",
        string="Model",
        ondelete="cascade",
        index=True,
        help="Model for which this method is allowed. Empty when All Models is enabled.",
    )
    wildcard = fields.Boolean(
        string="All Models",
        default=False,
        help="Allow this method for every model permitted by the tool contract.",
    )

    @api.constrains("name", "tool_id", "config_id", "model_id", "wildcard")
    def _check_method_line(self):
        for line in self:
            if bool(line.tool_id) == bool(line.config_id):
                raise ValidationError(
                    _(
                        "An allowed method line must belong to exactly one tool or one confidentiality configuration."
                    )
                )
            if not line.name or not line.name.isidentifier():
                raise ValidationError(
                    _(
                        "Method name '%(method)s' must be a valid Python identifier.",
                        method=line.name,
                    )
                )
            if (
                line.tool_id
                and line.name.startswith("_")
                and not line.tool_id.confidential_allow_private_methods
            ):
                raise ValidationError(
                    _(
                        "Private method '%(method)s' requires 'Allow Private Methods' on the tool.",
                        method=line.name,
                    )
                )
            if line.tool_id and not line.wildcard and not line.model_id:
                raise ValidationError(
                    _("Select a model or enable 'All Models' for the allowed method.")
                )
            if line.config_id and line.wildcard:
                raise ValidationError(
                    _("'All Models' is only available for tool-level method declarations.")
                )

    @api.model_create_multi
    def create(self, vals_list):
        records = super().create(vals_list)
        self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
        return records

    def write(self, vals):
        result = super().write(vals)
        self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
        return result

    def unlink(self):
        result = super().unlink()
        self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
        return result
