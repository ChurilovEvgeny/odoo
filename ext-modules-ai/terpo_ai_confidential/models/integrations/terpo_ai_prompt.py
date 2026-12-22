from odoo import models


class TerpoAiPrompt(models.Model):
    _inherit = "terpo.ai.prompt"

    def _prepare_prompt_arguments(self, arguments):
        arguments = arguments or {}
        model_name = None
        related_model = arguments.get("related_model") or arguments.get("related_model_name")
        if isinstance(related_model, str) and related_model in self.env:
            model_name = related_model
        else:
            related_record = arguments.get("related_record")
            record = getattr(related_record, "_record", None)
            if record:
                model_name = record._name
        return self.env["terpo.ai.confidentiality.gateway"].sanitize_prompt_values(
            arguments,
            model_name=model_name,
        )

    def _prepare_prompt_messages(self, messages):
        return self.env["terpo.ai.confidentiality.gateway"].sanitize_provider_messages(
            messages
        )
