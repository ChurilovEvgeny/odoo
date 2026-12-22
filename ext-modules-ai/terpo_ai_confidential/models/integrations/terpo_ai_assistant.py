from odoo import models


class TerpoAiAssistant(models.Model):
    _inherit = "terpo.ai.assistant"

    def _prepare_evaluated_default_values(self, values, context):
        if not values:
            return values
        context = context or {}
        model_name = context.get("related_model") or context.get("related_model_name")
        if not isinstance(model_name, str) or model_name not in self.env:
            record = getattr(context.get("related_record"), "_record", None)
            if not record:
                related_record = context.get("related_record")
                record = related_record if hasattr(related_record, "_name") else None
            model_name = record._name if record else None
        return self.env["terpo.ai.confidentiality.gateway"].sanitize_prompt_values(
            values,
            model_name=model_name,
        )

    def _get_default_value_on_render_error(self, key, value, context, error):
        return ""
