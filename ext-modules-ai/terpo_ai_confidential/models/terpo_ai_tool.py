from odoo import models


class TerpoAiTool(models.Model):
    _inherit = "terpo.ai.tool"

    def _tool_pre_execute(self, parameters):
        parameters = super()._tool_pre_execute(parameters)
        self.env["terpo.ai.data.guard"].validate_tool_call(self, parameters)
        return parameters

    def _tool_post_execute(self, parameters, result):
        result = super()._tool_post_execute(parameters, result)
        return self.env["terpo.ai.data.guard"].sanitize_tool_result(
            self, parameters, result
        )
