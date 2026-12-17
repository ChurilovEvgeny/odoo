import copy

from odoo import models
from odoo.exceptions import UserError

CHAT_DISPLAY_READONLY_IMPLEMENTATIONS = (
    "odoo_record_retriever",
    "odoo_model_inspector",
)


class TerpoAiTool(models.Model):
    _inherit = "terpo.ai.tool"

    def _tool_pre_execute(self, parameters):
        parameters = super()._tool_pre_execute(parameters)
        if (
            self.env.context.get("terpo_ai_chat_display")
            and self.implementation in CHAT_DISPLAY_READONLY_IMPLEMENTATIONS
        ):
            return parameters
        self.env["terpo.ai.data.guard"].validate_tool_call(self, parameters)
        return parameters

    def _tool_post_execute(self, parameters, result):
        result = super()._tool_post_execute(parameters, result)
        if self.env.context.get("terpo_ai_chat_display"):
            return result
        return self.env["terpo.ai.data.guard"].sanitize_tool_result(self, parameters, result)

    def _tool_post_execute_chat(self, parameters, result):
        guard = self.env["terpo.ai.data.guard"]
        if self.implementation in CHAT_DISPLAY_READONLY_IMPLEMENTATIONS:
            try:
                guard.validate_tool_call(self, parameters)
            except UserError:
                return {"error": "Access denied by confidentiality policy"}
            return guard.sanitize_tool_result(self, parameters, copy.deepcopy(result))
        return super()._tool_post_execute_chat(parameters, result)
