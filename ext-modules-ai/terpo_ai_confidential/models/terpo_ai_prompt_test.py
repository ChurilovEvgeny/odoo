from odoo import models


class TerpoAiPromptTest(models.TransientModel):
    _inherit = "terpo.ai.prompt.test"

    def _sanitize_sample_context(self, record, context):
        if not record or not context:
            return context
        gateway = self.env["terpo.ai.confidentiality.gateway"]
        record_values = {key: value for key, value in context.items() if key.startswith("record_")}
        sanitized_values = gateway.sanitize_prompt_values(record_values, model_name=record._name)
        result = {key: value for key, value in context.items() if not key.startswith("record_")}
        result.update(sanitized_values)
        if "related_res_id" in result:
            result["related_res_id"] = gateway._sanitize_record_id(
                record._name, result["related_res_id"]
            )
        return result

    def _prepare_test_user_context(self, user_context, related_record):
        model_name = related_record._name if related_record else None
        return self.env["terpo.ai.confidentiality.gateway"].sanitize_prompt_values(
            user_context or {},
            model_name=model_name,
        )

    def _prepare_test_context(self, context, related_record):
        return self.env["terpo.ai.confidentiality.gateway"].sanitize_context(
            context, thread=None
        )
