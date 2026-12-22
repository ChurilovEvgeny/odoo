from odoo import models


class TerpoAiUsagePoint(models.Model):
    _inherit = "terpo.ai.usage.point"

    def _prepare_prompt_context(self, context, res_model=None):
        context = context or {}
        model_name = context.get("related_model") or context.get("related_model_name") or res_model
        if not isinstance(model_name, str) or model_name not in self.env:
            record = getattr(context.get("related_record"), "_record", None)
            if not record:
                related_record = context.get("related_record")
                record = related_record if hasattr(related_record, "_name") else None
            model_name = record._name if record else None
        return self.env["terpo.ai.confidentiality.gateway"].sanitize_prompt_values(
            context, model_name=model_name
        )
