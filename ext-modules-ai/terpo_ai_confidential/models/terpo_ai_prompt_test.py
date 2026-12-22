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
        return gateway.sanitize_prompt_values(result, model_name=record._name)

    def _resolve_context_model(self, context, related_record=None):
        if related_record:
            return related_record._name
        context = context or {}
        candidate = context.get("related_model") or context.get("related_model_name")
        if isinstance(candidate, str) and candidate in self.env:
            return candidate
        related = context.get("related_record")
        record = getattr(related, "_record", None)
        if not record and related is not None and hasattr(related, "_name"):
            record = related
        return record._name if record else None

    def _prepare_test_user_context(self, user_context, related_record):
        user_context = user_context or {}
        model_name = self._resolve_context_model(user_context, related_record=related_record)
        return self.env["terpo.ai.confidentiality.gateway"].sanitize_prompt_values(
            user_context,
            model_name=model_name,
        )

    def _prepare_test_context(self, context, related_record):
        context = context or {}
        model_name = self._resolve_context_model(context, related_record=related_record)
        return self.env["terpo.ai.confidentiality.gateway"].sanitize_context(
            context, thread=None, model_name=model_name
        )
