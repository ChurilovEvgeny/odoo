from odoo import models


class TerpoAiRequest(models.Model):
    _inherit = "terpo.ai.request"

    def _prepare_messages_for_provider(self, messages):
        return self.env["terpo.ai.confidentiality.gateway"].sanitize_prompt_values(
            messages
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
