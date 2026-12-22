import json

from odoo import _, api, fields, models
from odoo.exceptions import ValidationError

from .common import TOOL_MODE_SELECTION

ALLOWED_CONTRACT_FIELDS = (
    "confidential_mode",
    "confidential_contract_active",
    "confidential_blocked",
    "confidential_allow_all_models",
    "confidential_allow_all_fields",
    "confidential_allow_all_methods",
    "confidential_allow_private_methods",
    "confidential_allowed_model_ids",
    "confidential_allowed_operations",
    "confidential_allowed_field_ids",
    "confidential_allowed_methods",
    "confidential_constraints_json",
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
        help=(
            "Determines how strictly the tool contract is declared and validated. "
            "Declarative: the contract must explicitly list Allowed Operations and either enable Allow All Models "
            "or select Allowed Models. Allowed Fields/Methods and Allow All Fields/Methods/Private Methods further "
            "restrict or extend the callable surface. Model, field, group, relation and method policies are still enforced. "
            "Restricted: like Declarative, but Allow All Models is ignored/forced off and at least one explicit Allowed Model "
            "must be selected together with Allowed Operations. Useful for fixed, narrow integrations. "
            "Trusted: privileged mode for tools that execute arbitrary custom code. An active and non-blocked Trusted contract "
            "is considered configured without requiring operations/models to be declared; if Allow All Models is disabled or "
            "operations are listed, those restrictions still apply. Trusted mode does not grant sudo() and does not bypass "
            "model, field, group, relation or method policies — the tool still runs in the current user's environment. "
            "Tools with an incomplete or missing contract are shown as Unconfigured and blocked before execution by default. "
            "A contract becomes Blocked when Security Contract Active is disabled or Explicitly Blocked is enabled, regardless of mode."
        ),
    )
    confidential_contract_active = fields.Boolean(
        string="Security Contract Active",
        default=True,
        help="Inactive security contracts block the tool immediately, even if other permissions are configured.",
    )
    confidential_blocked = fields.Boolean(
        string="Explicitly Blocked",
        default=False,
        help="Absolute tool denial with the highest priority. It cannot be overridden by model, field or group policies.",
    )
    confidential_allow_all_models = fields.Boolean(
        string="Allow All Models",
        default=False,
        help="Declarative tools may allow all models subject to model policies. "
        "Ignored for Restricted tools. When enabled, Allowed Models and the field selector are not restricted to the selected models. "
        "When disabled, only selected Allowed Models can be accessed.",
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
        help="Comma-separated operations explicitly permitted for this tool: "
        "read, create, write, unlink, inspection, method_execution, execute. "
        "An operation not listed here is denied before the tool runs.",
    )
    confidential_allow_all_fields = fields.Boolean(
        string="Allow All Fields",
        default=False,
        help="When enabled, field-level restrictions from this tool contract are ignored. "
        "When disabled, select specific Allowed Fields to restrict the tool; an empty selection keeps the legacy behavior (all fields subject to model and field policies).",
    )
    confidential_allowed_field_ids = fields.Many2many(
        "ir.model.fields",
        "terpo_ai_tool_confidential_field_rel",
        "tool_id",
        "field_id",
        string="Allowed Fields",
        help="Restrict tool access to specific fields of the selected models. "
        "Leave empty to allow all fields subject to model and field policies. "
        "If fields are selected and Allow All Fields is disabled, access to all other fields is denied.",
    )
    confidential_allow_all_methods = fields.Boolean(
        string="Allow All Methods",
        default=False,
        help="When enabled, the tool may execute any method of the models permitted by its contract. "
        "Private methods (_*) remain denied unless Allow Private Methods is also enabled.",
    )
    confidential_allow_private_methods = fields.Boolean(
        string="Allow Private Methods",
        default=False,
        help="When enabled, private methods whose names start with '_' may be executed when they are "
        "included in the allowed method list or allowed by Allow All Methods. Use with caution: "
        "private methods are internal implementation details and may bypass normal business checks.",
    )
    confidential_allowed_methods = fields.One2many(
        "terpo.ai.confidential.method",
        "tool_id",
        string="Allowed Methods",
        help="Additional public methods allowed for this tool contract, per model or for all permitted models. "
        "These methods extend the baseline safe method allowlist.",
    )
    confidential_constraints_json = fields.Text(
        string="External Payload Schema (JSON)",
        default="{}",
        help="Optional JSON object used only by sanitize_external_payload (MCP/external connectors) when no explicit schema is supplied. "
        "Expected shape: {\"schema\": {\"model\": \"res.partner\", \"fields\": [...], \"rows\": true, \"strict\": true}}. "
        "It is not used by standard CRUD tools.",
    )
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
            return True
        operations = self._parse_confidential_operations()
        if not operations:
            return False
        if self.confidential_mode == "restricted":
            return bool(self.confidential_allowed_model_ids)
        return bool(
            self.confidential_allow_all_models or self.confidential_allowed_model_ids
        )

    def _has_confidential_contract_declaration(self):
        self.ensure_one()
        return bool(
            self.confidential_allowed_operations
            or self.confidential_allowed_model_ids
            or self.confidential_allowed_field_ids
            or self.confidential_allow_all_models
            or self.confidential_allow_all_fields
            or self.confidential_allow_all_methods
            or self.confidential_allow_private_methods
            or self.confidential_allowed_methods
            or self.confidential_blocked
        )

    @api.constrains("confidential_allowed_operations")
    def _check_confidential_allowed_operations(self):
        for tool in self:
            for operation in tool._parse_confidential_operations():
                if operation not in ALLOWED_CONTRACT_OPERATIONS:
                    raise ValidationError(
                        _("Unknown security contract operation '%s'.", operation)
                    )

    @api.constrains("confidential_constraints_json")
    def _check_confidential_contract_json(self):
        for tool in self:
            value = tool.confidential_constraints_json
            if not value:
                continue
            try:
                parsed = json.loads(value)
            except (TypeError, ValueError) as error:
                raise ValidationError(
                    _(
                        "Field 'External Payload Schema (JSON)' must contain valid JSON: %(error)s",
                        error=error,
                    )
                ) from error
            if not isinstance(parsed, dict):
                raise ValidationError(
                    _("Field 'External Payload Schema (JSON)' must contain a JSON object.")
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
        if policy.get("allow_all_methods"):
            return self._get_model_public_methods(
                model_name,
                include_private=bool(policy.get("allow_private_methods")),
            )
        configured = policy.get("allowed_methods") or {}
        per_model = configured.get(model_name)
        if per_model is None:
            per_model = configured.get("*")
        if isinstance(per_model, list):
            return {str(method) for method in per_model}
        return set()

    def get_allowed_methods_for_execution(self, model_name):
        allowed = super().get_allowed_methods_for_execution(model_name)
        conf = self.env["terpo.ai.confidential.policy.engine"].get_model_policy(model_name)
        if conf.get("has_config") and conf.get("allow_method_execution"):
            allowed |= {str(method) for method in (conf.get("allowed_methods") or ())}
        return allowed

    @api.model
    def _get_model_public_methods(self, model_name, include_private=False):
        if not model_name or model_name not in self.env:
            return set()
        model_cls = type(self.env[model_name])
        methods = set()
        for attr in dir(model_cls):
            is_dunder = attr.startswith("__") and attr.endswith("__")
            if attr.startswith("_") and (is_dunder or not include_private):
                continue
            try:
                value = getattr(model_cls, attr, None)
            except Exception:
                continue
            if callable(value):
                methods.add(attr)
        return methods

    @api.model
    def get_confidential_method_options(
        self, model_ids=None, allow_all_models=False, allow_private_methods=False
    ):
        """Return method choices for the Confidentiality method selector."""
        methods = set(self.get_safe_method_allowlist())
        models = self.env["ir.model"].sudo().browse(model_ids or []).exists()
        if allow_all_models and not models:
            models = self.env["ir.model"].sudo().search([("model", "!=", False)])
        for model in models:
            methods |= self._get_model_public_methods(
                model.model, include_private=allow_private_methods
            )
        return sorted(methods)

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
        records = super().create(vals_list)
        self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
        for record, vals in zip(records, vals_list):
            if any(field in vals for field in ALLOWED_CONTRACT_FIELDS):
                record._audit_confidential_contract_change("contract_create")
        return records

    def write(self, vals):
        result = super().write(vals)
        contract_changed = any(field in vals for field in ALLOWED_CONTRACT_FIELDS)
        if contract_changed or any(
            field in vals
            for field in (
                "name",
                "implementation",
                "function_operation",
                "decorator_model",
                "decorator_method",
                "active",
            )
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
