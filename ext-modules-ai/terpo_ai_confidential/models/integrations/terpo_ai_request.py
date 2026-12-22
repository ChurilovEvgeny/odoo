from odoo import models


class TerpoAiRequest(models.Model):
    _inherit = "terpo.ai.request"

    def _resolve_context_model(self, context, model_name=None):
        if isinstance(model_name, str) and model_name in self.env:
            return model_name
        context = context or {}
        candidate = context.get("related_model") or context.get("related_model_name")
        if isinstance(candidate, str) and candidate in self.env:
            return candidate
        related_record = context.get("related_record")
        record = getattr(related_record, "_record", None)
        if not record and related_record is not None and hasattr(related_record, "_name"):
            record = related_record
        return record._name if record else None

    def _prepare_messages_for_provider(self, messages, context=None, model_name=None):
        model_name = self._resolve_context_model(context, model_name=model_name)
        return self.env["terpo.ai.confidentiality.gateway"].sanitize_provider_messages(
            messages, model_name=model_name
        )

    def _prepare_embedding_inputs(self, inputs, res_model=None):
        return self.env["terpo.ai.confidentiality.gateway"].sanitize_provider_texts(
            inputs, model_name=res_model
        )

    def _prepare_generate_input(self, input_data, res_model=None):
        return self.env["terpo.ai.confidentiality.gateway"].sanitize_provider_payload(
            input_data, model_name=res_model
        )

    def _prepare_tool_results_for_storage(self, results):
        sanitized = []
        for item in results or []:
            if isinstance(item, dict) and "display_result" in item:
                clean = {key: value for key, value in item.items() if key != "display_result"}
                if "llm_result" in item:
                    clean["result"] = item.get("llm_result")
                else:
                    clean["result"] = {
                        "error": "Tool result unavailable for LLM"
                    }
                clean.pop("llm_result", None)
                sanitized.append(clean)
            else:
                sanitized.append(item)
        return sanitized
