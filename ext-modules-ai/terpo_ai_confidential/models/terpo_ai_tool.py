import json

from odoo import _, api, fields, models
from odoo.exceptions import ValidationError

from .common import TOOL_MODE_SELECTION

ALLOWED_CONTRACT_FIELDS = (
    "confidential_mode",
    "confidential_contract_active",
    "confidential_blocked",
    "confidential_allow_all_models",
    "confidential_allowed_model_ids",
    "confidential_allowed_operations",
    "confidential_allowed_fields",
    "confidential_allowed_methods",
    "confidential_constraints_json",
    "confidential_requires_admin_approval",
    "confidential_admin_approved",
    "confidential_note",
)

ALLOWED_CONTRACT_OPERATIONS = {
    "read",
    "create",
    "write",
    "unlink",
    "inspection",
    "method_execution",
    "execute",
    "search",
    "group_by",
    "sort",
    "aggregate",
}


class TerpoAiTool(models.Model):
    _inherit = "terpo.ai.tool"

    confidential_mode = fields.Selection(
        TOOL_MODE_SELECTION,
        string="Security Mode",
        default="declarative",
        help="Declarative: explicitly declares models, operations, fields and methods. "
        "Restricted: explicitly assigned permissions without arbitrary models. "
        "Trusted: privileged tool requiring explicit administrator approval.",
    )
    confidential_contract_active = fields.Boolean(
        string="Security Contract Active",
        default=True,
        help="Inactive security contracts block the tool.",
    )
    confidential_blocked = fields.Boolean(
        string="Explicitly Blocked",
        default=False,
        help="Absolute tool denial (highest priority).",
    )
    confidential_allow_all_models = fields.Boolean(
        string="Allow All Models",
        default=False,
        help="Declarative tools may allow all models subject to model policies. "
        "Ignored for Restricted tools.",
    )
    confidential_allowed_model_ids = fields.Many2many(
        "ir.model",
        "terpo_ai_tool_confidential_model_rel",
        "tool_id",
        "model_id",
        string="Allowed Models",
    )
    confidential_allowed_operations = fields.Char(
        string="Allowed Operations",
        default="",
        help="Comma-separated operations: read, create, write, unlink, inspection, "
        "method_execution, execute.",
    )
    confidential_allowed_fields = fields.Text(
        string="Allowed Fields (JSON)",
        default="{}",
        help="JSON mapping model name to a list of allowed fields, or '*' for all models. "
        "An empty object means all fields are allowed subject to field policies.",
    )
    confidential_allowed_methods = fields.Text(
        string="Allowed Methods (JSON)",
        default="{}",
        help="JSON mapping model name (or '*') to a list of allowed method names.",
    )
    confidential_constraints_json = fields.Text(
        string="Additional Constraints (JSON)",
        default="{}",
        help="Optional JSON object with additional tool constraints.",
    )
    confidential_requires_admin_approval = fields.Boolean(
        string="Requires Admin Approval",
        default=False,
    )
    confidential_admin_approved = fields.Boolean(
        string="Admin Approved",
        default=False,
        help="Required for trusted tools. Does not grant sudo() automatically.",
    )
    confidential_note = fields.Text(string="Confidentiality Note")

    # ------------------------------------------------------------------
    # Contract helpers
    # ------------------------------------------------------------------

    def _parse_confidential_operations(self):
        self.ensure_one()
        return [
            item.strip()
            for item in (self.confidential_allowed_operations or "").split(",")
            if item.strip()
        ]

    def _is_confidential_contract_configured(self):
        self.ensure_one()
        if not self.confidential_contract_active or self.confidential_blocked:
            return False
        if self.confidential_mode == "trusted":
            return bool(self.confidential_admin_approved)
        operations = self._parse_confidential_operations()
        if not operations:
            return False
        if self.confidential_mode == "restricted":
            return bool(self.confidential_allowed_model_ids)
        return bool(self.confidential_allow_all_models or self.confidential_allowed_model_ids)

    def _has_confidential_contract_declaration(self):
        self.ensure_one()
        return bool(
            self.confidential_allowed_operations
            or self.confidential_allowed_model_ids
            or self.confidential_allow_all_models
            or self.confidential_blocked
            or self.confidential_mode == "trusted"
            or self.confidential_admin_approved
        )

    @api.constrains("confidential_allowed_operations")
    def _check_confidential_allowed_operations(self):
        for tool in self:
            for operation in tool._parse_confidential_operations():
                if operation not in ALLOWED_CONTRACT_OPERATIONS:
                    raise ValidationError(
                        _("Unknown security contract operation '%s'.", operation)
                    )

    @api.constrains(
        "confidential_allowed_fields",
        "confidential_allowed_methods",
        "confidential_constraints_json",
    )
    def _check_confidential_contract_json(self):
        for tool in self:
            for field_name in (
                "confidential_allowed_fields",
                "confidential_allowed_methods",
                "confidential_constraints_json",
            ):
                value = tool[field_name]
                if not value:
                    continue
                try:
                    parsed = json.loads(value)
                except (TypeError, ValueError) as error:
                    raise ValidationError(
                        _(
                            "Field '%(field)s' must contain valid JSON: %(error)s",
                            field=field_name,
                            error=error,
                        )
                    ) from error
                if not isinstance(parsed, dict):
                    raise ValidationError(
                        _("Field '%s' must contain a JSON object.", field_name)
                    )

    # ------------------------------------------------------------------
    # Security contract hooks
    # ------------------------------------------------------------------

    def _get_security_contract_state_map(self, tools):
        state_map = {}
        for tool in tools:
            declared = tool._has_confidential_contract_declaration()
            if tool.confidential_blocked or not tool.confidential_contract_active:
                state_map[tool.id] = ("blocked", True)
            elif tool._is_confidential_contract_configured():
                state_map[tool.id] = ("configured", True)
            else:
                state_map[tool.id] = ("unconfigured", declared)
        return state_map

    def _get_contract_allowed_methods(self, model_name):
        policy = self.env["terpo.ai.confidential.policy.engine"].get_tool_policy(self)
        configured = policy.get("allowed_methods") or {}
        per_model = configured.get(model_name)
        if per_model is None:
            per_model = configured.get("*")
        if isinstance(per_model, list):
            return {str(method) for method in per_model}
        return set()

    # ------------------------------------------------------------------
    # Lifecycle hooks
    # ------------------------------------------------------------------

    def _execute_with_security(self, parameters, execution_context=None):
        if self.env.context.get("terpo_ai_gateway_internal"):
            return super()._execute_with_security(
                parameters, execution_context=execution_context
            )
        response = self.env["terpo.ai.confidentiality.gateway"].execute_tool(
            self,
            parameters,
            execution_context=execution_context,
            channel="execute",
        )
        return response["llm_result"]

    def _execute_for_chat_with_security(self, parameters, execution_context=None):
        if self.env.context.get("terpo_ai_gateway_internal"):
            return super()._execute_for_chat_with_security(
                parameters, execution_context=execution_context
            )
        return self.env["terpo.ai.confidentiality.gateway"].execute_tool(
            self,
            parameters,
            execution_context=execution_context,
            channel="chat",
        )

    def _tool_pre_execute(self, parameters):
        parameters = super()._tool_pre_execute(parameters)
        if self.env.context.get("terpo_ai_gateway_internal"):
            return parameters
        self.env["terpo.ai.confidential.access.validator"].validate_tool_call(
            self, parameters
        )
        return parameters

    def _tool_post_execute(self, parameters, result):
        result = super()._tool_post_execute(parameters, result)
        if self.env.context.get("terpo_ai_gateway_internal"):
            return result
        if self.env.context.get("terpo_ai_chat_display"):
            return result
        return self.env["terpo.ai.confidentiality.gateway"]._sanitize_tool_result(
            self, parameters, result
        )

    def _tool_post_execute_chat(self, parameters, result):
        if self.env.context.get("terpo_ai_gateway_internal"):
            return result
        return super()._tool_post_execute_chat(parameters, result)

    @api.model
    def _record_security_failure_audit(self, tool_name, error, execution_context=None, parameters=None):
        reason_code = getattr(error, "reason_code", None)
        if not reason_code:
            return None
        service = self.env["terpo.ai.confidential.audit.service"]
        tool_record = (
            self.with_context(active_test=False).sudo().search([("name", "=", tool_name)], limit=1)
            if tool_name
            else self.browse()
        )
        params = parameters if isinstance(parameters, dict) else {}
        if not params and isinstance(parameters, str):
            try:
                params = self._parse_call_arguments(parameters)
            except Exception:
                params = {}
        model_name = (
            params.get("model")
            or params.get("model_name")
            or (tool_record.decorator_model if tool_record else None)
        )
        request_uid = service.get_request_uid()
        existing = self.env["terpo.ai.confidential.audit"].sudo().search_count(
            [
                ("request_uid", "=", request_uid),
                ("decision", "=", "blocked"),
                ("reason_code", "=", reason_code),
                ("model_name", "=", model_name or False),
            ]
        )
        if existing:
            return None
        context = execution_context if isinstance(execution_context, dict) else {}
        operation = tool_record.get_security_operation_type() if tool_record else False
        service.log(
            "blocked",
            model_name=model_name,
            operation=operation,
            tool=tool_record,
            thread=context.get("thread"),
            reason_code=reason_code,
            field_names=params.get("fields") if isinstance(params.get("fields"), list) else [],
            source=context.get("source") or "execute",
            event_type="tool_call",
        )
        return None

    # ------------------------------------------------------------------
    # CRUD / cache / audit hooks
    # ------------------------------------------------------------------

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if vals.get("confidential_mode") == "trusted" and "confidential_requires_admin_approval" not in vals:
                vals["confidential_requires_admin_approval"] = True
        records = super().create(vals_list)
        self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
        for record, vals in zip(records, vals_list):
            if any(field in vals for field in ALLOWED_CONTRACT_FIELDS):
                record._audit_confidential_contract_change("contract_create")
        return records

    def write(self, vals):
        if vals.get("confidential_mode") == "trusted" and "confidential_requires_admin_approval" not in vals:
            vals = dict(vals, confidential_requires_admin_approval=True)
        result = super().write(vals)
        contract_changed = any(field in vals for field in ALLOWED_CONTRACT_FIELDS)
        if contract_changed or any(
            field in vals
            for field in ("name", "implementation", "function_operation", "decorator_model", "active")
        ):
            self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
        if contract_changed:
            for tool in self:
                tool._audit_confidential_contract_change("contract_write")
        return result

    def unlink(self):
        tool_names = [(tool.id, tool.name) for tool in self]
        result = super().unlink()
        self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
        for _tool_id, tool_name in tool_names:
            self.env["terpo.ai.confidential.audit.service"].log(
                "allowed",
                operation="contract_unlink",
                tool=tool_name,
                reason_code="configuration_changed",
                source="config",
                event_type="contract",
            )
        return result

    def _audit_confidential_contract_change(self, operation):
        self.ensure_one()
        self.env["terpo.ai.confidential.audit.service"].log(
            "allowed",
            operation=operation,
            tool=self,
            reason_code="configuration_changed",
            source="config",
            event_type="contract",
        )
