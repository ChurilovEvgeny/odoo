import ast
import json

from odoo import _, api, models
from odoo.exceptions import AccessError

from odoo.addons.terpo_ai_tool.models.terpo_ai_tool_security import SAFE_METHOD_ALLOWLIST
from odoo.addons.terpo_ai_tool.models.domain_utils import (
    iter_domain_leaves,
    normalize_domain_for_validation,
)

from ..common import (
    MAX_DEPTH,
    REASON_CODES,
    TerpoAiConfidentialityError,
    WRITE_OPERATIONS,
)


VALID_X2MANY_COMMANDS = {0, 1, 2, 3, 4, 5, 6}
ALLOWED_AGGREGATES = {
    "count",
    "count_distinct",
    "sum",
    "avg",
    "min",
    "max",
    "array_agg",
    "array_agg_distinct",
    "bool_and",
    "bool_or",
}


class TerpoAiConfidentialAccessValidator(models.AbstractModel):
    _name = "terpo.ai.confidential.access.validator"
    _description = "TERPO AI Confidentiality Access Validator"

    # ------------------------------------------------------------------
    # Tool calls
    # ------------------------------------------------------------------

    @api.model
    def validate_tool_call(self, tool, parameters):
        """Validate a tool call before any business data is touched."""
        if not isinstance(parameters, dict):
            raise TerpoAiConfidentialityError(
                _("Tool parameters must be a dictionary."),
                reason_code=REASON_CODES["invalid_tool_parameters"],
            )
        engine = self.env["terpo.ai.confidential.policy.engine"]
        tool_policy = engine.get_tool_policy(tool)
        if not tool_policy.get("configured") or tool_policy.get("blocked") or not tool_policy.get("active"):
            reason_code = tool_policy.get("reason_code") or REASON_CODES["tool_unconfigured"]
            raise TerpoAiConfidentialityError(
                _("Tool '%(tool)s' is blocked: %(reason)s", tool=tool.name or tool_policy.get("tool_name"), reason=reason_code),
                reason_code=reason_code,
            )
        implementation = tool.implementation
        params = parameters
        model_name = params.get("model") or params.get("model_name")
        if implementation == "odoo_record_retriever":
            self._require_model_name(model_name)
            self.validate_read(
                model_name,
                params.get("fields") or ["display_name"],
                params.get("domain"),
                order=params.get("order"),
                tool=tool,
            )
        elif implementation == "odoo_record_creator":
            self._require_model_name(model_name)
            self._validate_model_operation(model_name, "create", tool)
            fields = params.get("fields")
            if isinstance(fields, dict):
                self.validate_create(model_name, fields, tool=tool)
            elif fields is not None:
                raise TerpoAiConfidentialityError(
                    _("'fields' must be a dictionary."),
                    reason_code=REASON_CODES["invalid_tool_parameters"],
                )
            records = params.get("records")
            if records is not None:
                if not isinstance(records, list) or any(not isinstance(item, dict) for item in records):
                    raise TerpoAiConfidentialityError(
                        _("'records' must be a list of dictionaries."),
                        reason_code=REASON_CODES["invalid_tool_parameters"],
                    )
                for record_vals in records:
                    self.validate_create(model_name, record_vals, tool=tool)
            if fields is None and records is None:
                raise TerpoAiConfidentialityError(
                    _("Either 'fields' or 'records' must be provided."),
                    reason_code=REASON_CODES["invalid_tool_parameters"],
                )
        elif implementation == "odoo_record_updater":
            self._require_model_name(model_name)
            values = params.get("values")
            if not isinstance(values, dict):
                raise TerpoAiConfidentialityError(
                    _("'values' must be a dictionary."),
                    reason_code=REASON_CODES["invalid_tool_parameters"],
                )
            self.validate_write(model_name, values, params.get("domain"), tool=tool)
        elif implementation == "odoo_record_unlinker":
            self._require_model_name(model_name)
            self.validate_unlink(model_name, params.get("domain"), tool=tool)
        elif implementation == "odoo_model_inspector":
            self._require_model_name(model_name)
            self.validate_inspection(model_name, tool=tool)
        elif implementation == "odoo_model_method_executor":
            self._require_model_name(model_name)
            self.validate_method_execution(
                model_name,
                params.get("method"),
                args=params.get("args"),
                kwargs=params.get("kwargs"),
                tool=tool,
            )
        elif implementation == "function":
            self._validate_function_tool(tool, params)
        else:
            raise TerpoAiConfidentialityError(
                _("Unknown tool implementation '%s' cannot be validated.", implementation),
                reason_code=REASON_CODES["unknown_implementation"],
            )
        return True

    def _validate_function_tool(self, tool, params):
        tool_policy = self.env["terpo.ai.confidential.policy.engine"].get_tool_policy(tool)
        operation = tool.function_operation
        if operation not in ("read", "write", "execute"):
            raise TerpoAiConfidentialityError(
                _("Custom tool '%s' has no declared operation.", tool.name),
                reason_code=REASON_CODES["tool_unconfigured"],
            )
        model_name = tool.decorator_model
        if not model_name:
            if tool_policy.get("mode") != "trusted":
                raise TerpoAiConfidentialityError(
                    _("Custom tool '%s' without a declared model requires a Trusted contract.", tool.name),
                    reason_code=REASON_CODES["tool_model_denied"],
                )
            return True
        if operation == "execute" and tool_policy.get("mode") != "trusted":
            raise TerpoAiConfidentialityError(
                _("Custom execute tool '%s' requires a Trusted contract.", tool.name),
                reason_code=REASON_CODES["tool_operation_denied"],
            )
        if operation == "read":
            self._validate_model_operation(model_name, "read", tool)
            if "fields" in params:
                self.validate_read(
                    model_name,
                    params.get("fields"),
                    params.get("domain"),
                    order=params.get("order"),
                    tool=tool,
                )
        elif operation == "write":
            self._validate_model_operation(model_name, "write", tool)
            values = None
            for key in ("values", "fields"):
                candidate = params.get(key)
                if isinstance(candidate, dict):
                    values = candidate
                    break
            if values is not None:
                self.validate_write(model_name, values, params.get("domain"), tool=tool)
        return True

    # ------------------------------------------------------------------
    # Read / domain / order
    # ------------------------------------------------------------------

    @api.model
    def validate_read(self, model_name, fields, domain, order=None, tool=None):
        """Validate fields, domain and order before executing a read."""
        self._validate_model_exists(model_name)
        self._validate_model_operation(model_name, "read", tool)
        if fields not in (None, False):
            if isinstance(fields, str):
                fields = [fields]
            if not isinstance(fields, (list, tuple)):
                raise TerpoAiConfidentialityError(
                    _("'fields' must be a list of field names."),
                    reason_code=REASON_CODES["invalid_tool_parameters"],
                )
            for field_name in fields:
                if not isinstance(field_name, str) or not field_name:
                    raise TerpoAiConfidentialityError(
                        _("Invalid field name in read request."),
                        reason_code=REASON_CODES["invalid_domain_field"],
                    )
                self._validate_read_field(model_name, field_name, tool)
        self.validate_domain(model_name, domain, tool=tool)
        self.validate_order(model_name, order, tool=tool)
        return True

    def validate_domain(self, model_name, domain, tool=None, operation="search", depth=0):
        """Validate every leaf of a domain after Odoo normalization."""
        self._validate_model_exists(model_name)
        if depth > MAX_DEPTH:
            raise TerpoAiConfidentialityError(
                _("The domain nesting depth exceeds the allowed limit."),
                reason_code=REASON_CODES["limit_exceeded"],
            )
        normalized = self._normalize_domain(domain)
        from odoo.osv import expression

        for field_name, operator, value in iter_domain_leaves(normalized):
            if not isinstance(field_name, str):
                if field_name in (0, 1):
                    continue
                raise TerpoAiConfidentialityError(
                    _("Invalid domain field."),
                    reason_code=REASON_CODES["invalid_domain_field"],
                )
            field = self._resolve_domain_field(model_name, field_name, tool=tool)
            if not isinstance(operator, str) or operator.lower() not in expression.TERM_OPERATORS + ("any", "not any", "<>"):
                raise TerpoAiConfidentialityError(
                    _("Invalid domain operator: %s", operator),
                    reason_code=REASON_CODES["invalid_domain"],
                )
            normalized_leaf = expression.normalize_leaf((field_name, operator, value))
            normalized_operator = normalized_leaf[1].lower()
            if normalized_operator in ("any", "not any"):
                if not field or not field.relational or not field.comodel_name:
                    raise TerpoAiConfidentialityError(
                        _("Operator '%s' requires a relational field.", normalized_operator),
                        reason_code=REASON_CODES["invalid_domain"],
                    )
                subdomain = value if isinstance(value, (list, tuple)) else []
                self.validate_domain(
                    field.comodel_name,
                    subdomain,
                    tool=tool,
                    operation=operation,
                    depth=depth + 1,
                )
            policy = self._resolve_domain_policy(model_name, field_name, tool=tool, operation=operation)
            if policy["decision"] in ("block", "mask"):
                raise TerpoAiConfidentialityError(
                    _("Filtering by confidential field '%(model)s.%(field)s' is not allowed for AI access.", model=model_name, field=field_name),
                    reason_code=REASON_CODES["invalid_domain_field"],
                )
        return True

    def validate_order(self, model_name, order, tool=None):
        """Deny sorting by confidential or masked fields."""
        if not order:
            return True
        self._validate_model_exists(model_name)
        if not isinstance(order, str):
            raise TerpoAiConfidentialityError(
                _("'order' must be a string."),
                reason_code=REASON_CODES["invalid_order"],
            )
        for token in order.split(","):
            parts = token.strip().split()
            if not parts:
                continue
            if len(parts) > 2 or (len(parts) == 2 and parts[1].lower() not in ("asc", "desc")):
                raise TerpoAiConfidentialityError(
                    _("Invalid order clause '%s'.", token),
                    reason_code=REASON_CODES["invalid_order"],
                )
            field_name = parts[0]
            policy = self._resolve_order_policy(model_name, field_name, tool=tool)
            if policy["decision"] in ("block", "mask"):
                raise TerpoAiConfidentialityError(
                    _("Sorting by confidential field '%(model)s.%(field)s' is not allowed for AI access.", model=model_name, field=field_name),
                    reason_code=REASON_CODES["invalid_order"],
                )
        return True

    @api.model
    def validate_group_by(self, model_name, groupby, tool=None):
        """Validate read_group/groupby fields."""
        self._validate_model_exists(model_name)
        self._validate_model_operation(model_name, "read", tool)
        if not groupby:
            return True
        expressions = groupby if isinstance(groupby, (list, tuple)) else str(groupby).split(",")
        for expression in expressions:
            if not isinstance(expression, str):
                raise TerpoAiConfidentialityError(
                    _("Invalid groupby expression."),
                    reason_code=REASON_CODES["invalid_group_by"],
                )
            field_name = expression.strip().split(":")[0]
            if not field_name:
                continue
            policy = self._resolve_operation_path(model_name, field_name, "group_by", tool)
            if policy["decision"] in ("block", "mask"):
                raise TerpoAiConfidentialityError(
                    _("Grouping by confidential field '%(model)s.%(field)s' is not allowed.", model=model_name, field=field_name),
                    reason_code=REASON_CODES["invalid_group_by"],
                )
        return True

    @api.model
    def validate_aggregation(self, model_name, aggregates, tool=None):
        """Validate aggregate expressions."""
        self._validate_model_exists(model_name)
        self._validate_model_operation(model_name, "read", tool)
        if not aggregates:
            return True
        expressions = aggregates if isinstance(aggregates, (list, tuple)) else [aggregates]
        for expression in expressions:
            if not isinstance(expression, str):
                raise TerpoAiConfidentialityError(
                    _("Invalid aggregate expression."),
                    reason_code=REASON_CODES["invalid_aggregate"],
                )
            parts = expression.strip().split(":")
            if len(parts) != 2:
                raise TerpoAiConfidentialityError(
                    _("Invalid aggregate expression '%s'.", expression),
                    reason_code=REASON_CODES["invalid_aggregate"],
                )
            field_name, aggregate = parts[0].strip(), parts[1].strip().lower()
            if aggregate not in ALLOWED_AGGREGATES:
                raise TerpoAiConfidentialityError(
                    _("Unsupported aggregate function '%s'.", aggregate),
                    reason_code=REASON_CODES["invalid_aggregate"],
                )
            policy = self._resolve_operation_path(model_name, field_name, "aggregate", tool)
            if policy["decision"] in ("block", "mask"):
                raise TerpoAiConfidentialityError(
                    _("Aggregating confidential field '%(model)s.%(field)s' is not allowed.", model=model_name, field=field_name),
                    reason_code=REASON_CODES["invalid_aggregate"],
                )
        return True

    @api.model
    def validate_count(self, model_name, domain, tool=None):
        """Validate count()/search_count() arguments."""
        self._validate_model_exists(model_name)
        self._validate_model_operation(model_name, "read", tool)
        self.validate_domain(model_name, domain, tool=tool)
        return True

    @api.model
    def validate_name_search(self, model_name, domain=None, tool=None):
        """Validate name_search() arguments."""
        self._validate_model_exists(model_name)
        self._validate_model_operation(model_name, "read", tool)
        self.validate_domain(model_name, domain or [], tool=tool)
        return True

    # ------------------------------------------------------------------
    # Write operations
    # ------------------------------------------------------------------

    @api.model
    def validate_create(self, model_name, values, tool=None):
        """Validate create values, including nested relational commands."""
        self._validate_model_exists(model_name)
        self._validate_model_operation(model_name, "create", tool)
        if not isinstance(values, dict):
            raise TerpoAiConfidentialityError(
                _("Create values must be a dictionary."),
                reason_code=REASON_CODES["invalid_tool_parameters"],
            )
        self._validate_write_values(model_name, values, "create", tool, depth=0)
        return True

    @api.model
    def validate_write(self, model_name, values, domain, tool=None):
        """Validate write values and the selection domain."""
        self._validate_model_exists(model_name)
        self._validate_model_operation(model_name, "write", tool)
        if not isinstance(values, dict):
            raise TerpoAiConfidentialityError(
                _("Write values must be a dictionary."),
                reason_code=REASON_CODES["invalid_tool_parameters"],
            )
        self.validate_domain(model_name, domain, tool=tool)
        self._validate_write_values(model_name, values, "write", tool, depth=0)
        return True

    @api.model
    def validate_unlink(self, model_name, domain, tool=None):
        """Validate unlink operation and its selection domain."""
        self._validate_model_exists(model_name)
        self._validate_model_operation(model_name, "unlink", tool)
        self.validate_domain(model_name, domain, tool=tool)
        return True

    def _validate_write_values(self, model_name, values, operation, tool, depth):
        if depth > MAX_DEPTH:
            raise TerpoAiConfidentialityError(
                _("The write payload nesting depth exceeds the allowed limit."),
                reason_code=REASON_CODES["limit_exceeded"],
            )
        model_obj = self.env[model_name]
        engine = self.env["terpo.ai.confidential.policy.engine"]
        for field_name, value in values.items():
            if not isinstance(field_name, str):
                raise TerpoAiConfidentialityError(
                    _("Invalid write field name."),
                    reason_code=REASON_CODES["invalid_tool_parameters"],
                )
            field = model_obj._fields.get(field_name)
            if field is None:
                raise TerpoAiConfidentialityError(
                    _("Unknown field '%(model)s.%(field)s' in write payload.", model=model_name, field=field_name),
                    reason_code=REASON_CODES["unknown_field"],
                )
            policy = engine.resolve_policy(
                model_name,
                field_name=field_name,
                operation=operation,
                tool=tool,
            )
            if policy["decision"] == "block":
                raise TerpoAiConfidentialityError(
                    _("AI is not allowed to write confidential field '%(model)s.%(field)s'.", model=model_name, field=field_name),
                    reason_code=policy.get("reason_code") or REASON_CODES["field_blocked"],
                )
            if policy["decision"] == "mask":
                raise TerpoAiConfidentialityError(
                    _("Masking is not allowed for write operations on '%(model)s.%(field)s'.", model=model_name, field=field_name),
                    reason_code=REASON_CODES["field_write_masked"],
                )
            if field.type == "many2one":
                self._validate_related_model_for_write(field, tool)
            elif field.type in ("one2many", "many2many"):
                self._validate_x2many_commands(
                    model_name,
                    field,
                    value,
                    operation,
                    tool,
                    depth,
                    policy,
                )
        return True

    def _validate_related_model_for_write(self, field, tool):
        comodel = field.comodel_name
        if not comodel or comodel not in self.env:
            raise TerpoAiConfidentialityError(
                _("Related model '%s' does not exist.", comodel),
                reason_code=REASON_CODES["unknown_model"],
            )
        policy = self.env["terpo.ai.confidential.policy.engine"].resolve_policy(
            comodel, operation="read", tool=tool
        )
        if policy["decision"] == "block":
            raise TerpoAiConfidentialityError(
                _("Writing a relation to restricted model '%s' is not allowed.", comodel),
                reason_code=REASON_CODES["related_model_blocked"],
            )

    def _validate_x2many_commands(self, model_name, field, value, operation, tool, depth, field_policy):
        if value in (None, False):
            return True
        if not isinstance(value, (list, tuple)):
            raise TerpoAiConfidentialityError(
                _("Relational commands for '%(model)s.%(field)s' must be a list.", model=model_name, field=field.name),
                reason_code=REASON_CODES["invalid_relation_command"],
            )
        if depth + 1 > MAX_DEPTH:
            raise TerpoAiConfidentialityError(
                _("The relational command nesting depth exceeds the allowed limit."),
                reason_code=REASON_CODES["limit_exceeded"],
            )
        comodel = field.comodel_name
        if not comodel or comodel not in self.env:
            raise TerpoAiConfidentialityError(
                _("Related model '%s' does not exist.", comodel),
                reason_code=REASON_CODES["unknown_model"],
            )
        engine = self.env["terpo.ai.confidential.policy.engine"]
        related_conf = engine.get_model_policy(comodel)
        if engine.resolve_policy(comodel, operation="read", tool=tool)["decision"] == "block":
            raise TerpoAiConfidentialityError(
                _("Access to related model '%s' is blocked.", comodel),
                reason_code=REASON_CODES["related_model_blocked"],
            )
        relation_policy = field_policy.get("relation_policy") or "preserve"
        for command in value:
            if isinstance(command, int):
                # Bare record id is treated as link/set by Odoo.
                if relation_policy == "omit":
                    raise TerpoAiConfidentialityError(
                        _("Linking related records is disabled for '%(model)s.%(field)s'.", model=model_name, field=field.name),
                        reason_code=REASON_CODES["relation_omitted"],
                    )
                if engine.resolve_policy(comodel, operation="write", tool=tool)["decision"] == "block":
                    raise TerpoAiConfidentialityError(
                        _("Linking records of restricted model '%s' is not allowed.", comodel),
                        reason_code=REASON_CODES["related_model_blocked"],
                    )
                continue
            if not isinstance(command, (list, tuple)) or len(command) < 1:
                raise TerpoAiConfidentialityError(
                    _("Invalid relational command."),
                    reason_code=REASON_CODES["invalid_relation_command"],
                )
            code = command[0]
            if not isinstance(code, int) or code not in VALID_X2MANY_COMMANDS:
                raise TerpoAiConfidentialityError(
                    _("Unsupported relational command '%s'.", code),
                    reason_code=REASON_CODES["invalid_relation_command"],
                )
            if code in (0, 1):
                if len(command) < 3 or not isinstance(command[2], dict):
                    raise TerpoAiConfidentialityError(
                        _("Relational create/update command requires a values dictionary."),
                        reason_code=REASON_CODES["invalid_relation_command"],
                    )
                child_op = "create" if code == 0 else "write"
                if engine.resolve_policy(comodel, operation=child_op, tool=tool)["decision"] == "block":
                    raise TerpoAiConfidentialityError(
                        _("Operation '%(op)s' is blocked for related model '%(model)s'.", op=child_op, model=comodel),
                        reason_code=REASON_CODES["related_model_blocked"],
                    )
                self._validate_write_values(comodel, command[2], child_op, tool, depth + 1)
            elif code in (2, 3):
                if len(command) < 2:
                    raise TerpoAiConfidentialityError(
                        _("Relational delete/unlink command requires a record id."),
                        reason_code=REASON_CODES["invalid_relation_command"],
                    )
                if engine.resolve_policy(comodel, operation="unlink", tool=tool)["decision"] == "block":
                    raise TerpoAiConfidentialityError(
                        _("Unlink is blocked for related model '%s'.", comodel),
                        reason_code=REASON_CODES["related_model_blocked"],
                    )
            elif code in (4, 6):
                if code == 4 and len(command) < 2:
                    raise TerpoAiConfidentialityError(
                        _("Link command requires a record id."),
                        reason_code=REASON_CODES["invalid_relation_command"],
                    )
                if code == 6 and (len(command) < 3 or not isinstance(command[2], (list, tuple))):
                    raise TerpoAiConfidentialityError(
                        _("Set command requires a list of record ids."),
                        reason_code=REASON_CODES["invalid_relation_command"],
                    )
                if relation_policy == "omit":
                    raise TerpoAiConfidentialityError(
                        _("Linking related records is disabled for '%(model)s.%(field)s'.", model=model_name, field=field.name),
                        reason_code=REASON_CODES["relation_omitted"],
                    )
                if engine.resolve_policy(comodel, operation="write", tool=tool)["decision"] == "block":
                    raise TerpoAiConfidentialityError(
                        _("Linking records of restricted model '%s' is not allowed.", comodel),
                        reason_code=REASON_CODES["related_model_blocked"],
                    )
            elif code == 5:
                if relation_policy == "omit":
                    raise TerpoAiConfidentialityError(
                        _("Clearing related records is disabled for '%(model)s.%(field)s'.", model=model_name, field=field.name),
                        reason_code=REASON_CODES["relation_omitted"],
                    )
        return True

    # ------------------------------------------------------------------
    # Inspection and methods
    # ------------------------------------------------------------------

    @api.model
    def validate_inspection(self, model_name, tool=None):
        """Validate metadata inspection of a model."""
        self._validate_model_exists(model_name)
        engine = self.env["terpo.ai.confidential.policy.engine"]
        conf = engine.get_model_policy(model_name)
        if conf.get("has_config") and not conf.get("allow_inspection", True):
            raise TerpoAiConfidentialityError(
                _("Inspection of model '%s' is disabled by the confidentiality policy.", model_name),
                reason_code=REASON_CODES["inspection_denied"],
            )
        policy = engine.resolve_policy(model_name, operation="inspection", tool=tool)
        if policy["decision"] == "block":
            raise TerpoAiConfidentialityError(
                policy.get("reason") or _("Inspection is blocked."),
                reason_code=policy.get("reason_code") or REASON_CODES["inspection_denied"],
            )
        return True

    @api.model
    def validate_method_execution(self, model_name, method_name, args=None, kwargs=None, tool=None):
        """Validate method execution against an explicit allowlist."""
        self._validate_model_exists(model_name)
        if not isinstance(method_name, str) or not method_name:
            raise TerpoAiConfidentialityError(
                _("Method name is required."),
                reason_code=REASON_CODES["unknown_method"],
            )
        engine = self.env["terpo.ai.confidential.policy.engine"]
        allow_private = bool(
            tool and getattr(tool, "confidential_allow_private_methods", False)
        )
        if method_name.startswith("_") and not allow_private:
            raise TerpoAiConfidentialityError(
                _("Execution of private method '%s' is not allowed.", method_name),
                reason_code=REASON_CODES["unknown_method"],
            )
        conf = engine.get_model_policy(model_name)
        if conf.get("has_config") and not conf.get("allow_method_execution", False):
            raise TerpoAiConfidentialityError(
                _("Method execution is disabled for model '%s' by the confidentiality policy.", model_name),
                reason_code=REASON_CODES["method_execution_denied"],
            )
        policy = engine.resolve_policy(model_name, operation="method_execution", tool=tool)
        if policy["decision"] == "block":
            raise TerpoAiConfidentialityError(
                policy.get("reason") or _("Method execution is blocked for model '%s'.", model_name),
                reason_code=policy.get("reason_code") or REASON_CODES["method_execution_denied"],
            )
        allowed_methods = self._get_allowed_methods(model_name, tool)
        if method_name not in allowed_methods:
            raise TerpoAiConfidentialityError(
                _("Method '%(method)s' is not allowed for AI execution on model '%(model)s'.", method=method_name, model=model_name),
                reason_code=REASON_CODES["unknown_method"],
            )
        self._validate_method_arguments(model_name, method_name, args, kwargs, tool)
        return True

    def _get_allowed_methods(self, model_name, tool):
        allowed = set(SAFE_METHOD_ALLOWLIST)
        if tool:
            allowed |= set(tool.get_allowed_methods_for_execution(model_name) or ())
        conf = self.env["terpo.ai.confidential.policy.engine"].get_model_policy(model_name)
        if conf.get("has_config") and conf.get("allow_method_execution"):
            allowed |= {str(method) for method in (conf.get("allowed_methods") or ())}
        return allowed

    def _validate_method_arguments(self, model_name, method_name, args, kwargs, tool):
        actual_args = list(args or [])
        actual_kwargs = dict(kwargs or {})
        domain = None
        fields = None
        order = None
        groupby = None
        if method_name in ("search", "search_count", "search_read", "search_fetch", "read_group", "formatted_read_group"):
            if actual_args:
                domain = actual_args[0]
            elif "domain" in actual_kwargs:
                domain = actual_kwargs.get("domain")
            if method_name in ("search_read", "search_fetch"):
                if len(actual_args) > 1 and isinstance(actual_args[1], (list, tuple)):
                    fields = actual_args[1]
                elif "fields" in actual_kwargs:
                    fields = actual_kwargs.get("fields")
                if len(actual_args) > 2 and isinstance(actual_args[2], int):
                    pass
                elif "limit" in actual_kwargs:
                    pass
                if len(actual_args) > 3 and isinstance(actual_args[3], str):
                    order = actual_args[3]
                elif "order" in actual_kwargs:
                    order = actual_kwargs.get("order")
            if method_name in ("read_group", "formatted_read_group"):
                if len(actual_args) > 2 and isinstance(actual_args[2], (str, list, tuple)):
                    groupby = actual_args[2]
                elif "groupby" in actual_kwargs:
                    groupby = actual_kwargs.get("groupby")
                if len(actual_args) > 1 and isinstance(actual_args[1], (list, tuple)):
                    fields = actual_args[1]
                elif "fields" in actual_kwargs:
                    fields = actual_kwargs.get("fields")
                if len(actual_args) > 4 and isinstance(actual_args[4], str):
                    order = actual_args[4]
                elif "orderby" in actual_kwargs:
                    order = actual_kwargs.get("orderby")
            self.validate_domain(model_name, domain, tool=tool)
            if fields is not None:
                self.validate_read(model_name, fields, None, order=order, tool=tool)
            elif order is not None:
                self.validate_order(model_name, order, tool=tool)
            if groupby is not None:
                self.validate_group_by(model_name, groupby, tool=tool)
        elif method_name == "read":
            if len(actual_args) > 1 and isinstance(actual_args[1], (list, tuple)):
                fields = actual_args[1]
            elif "fields" in actual_kwargs:
                fields = actual_kwargs.get("fields")
            if fields is not None:
                self.validate_read(model_name, fields, None, tool=tool)
        return True

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _require_model_name(self, model_name):
        if not isinstance(model_name, str) or not model_name:
            raise TerpoAiConfidentialityError(
                _("Model name is required."),
                reason_code=REASON_CODES["invalid_tool_parameters"],
            )
        self._validate_model_exists(model_name)

    def _validate_model_exists(self, model_name):
        if not isinstance(model_name, str) or model_name not in self.env:
            raise TerpoAiConfidentialityError(
                _("Model '%s' does not exist in the Odoo environment.", model_name),
                reason_code=REASON_CODES["unknown_model"],
            )

    def _validate_model_operation(self, model_name, operation, tool=None):
        self._validate_model_exists(model_name)
        policy = self.env["terpo.ai.confidential.policy.engine"].resolve_policy(
            model_name,
            operation=operation,
            tool=tool,
        )
        if policy["decision"] == "block":
            raise TerpoAiConfidentialityError(
                policy.get("reason") or _("Operation '%(op)s' is blocked for model '%(model)s'.", op=operation, model=model_name),
                reason_code=policy.get("reason_code") or REASON_CODES["operation_blocked"],
            )
        return policy

    def _validate_read_field(self, model_name, field_name, tool=None):
        if field_name.startswith("_"):
            raise TerpoAiConfidentialityError(
                _("Private field '%(model)s.%(field)s' cannot be read.", model=model_name, field=field_name),
                reason_code=REASON_CODES["unknown_field"],
            )
        policy = self.env["terpo.ai.confidential.policy.engine"].resolve_policy(
            model_name,
            field_name=field_name,
            operation="read",
            tool=tool,
        )
        if policy["decision"] == "block":
            raise TerpoAiConfidentialityError(
                policy.get("reason") or _("AI access to confidential field '%(model)s.%(field)s' is restricted.", model=model_name, field=field_name),
                reason_code=policy.get("reason_code") or REASON_CODES["field_blocked"],
            )
        return policy

    def _normalize_domain(self, domain):
        try:
            return normalize_domain_for_validation(domain)
        except ValueError as error:
            raise TerpoAiConfidentialityError(
                _("The domain is syntactically invalid: %s", error),
                reason_code=REASON_CODES["invalid_domain"],
            ) from error

    def _resolve_domain_field(self, model_name, field_path, tool=None):
        current_model = model_name
        field = None
        for part in field_path.split("."):
            if not part or current_model not in self.env:
                raise TerpoAiConfidentialityError(
                    _("Invalid domain field '%(model)s.%(field)s'.", model=model_name, field=field_path),
                    reason_code=REASON_CODES["invalid_domain_field"],
                )
            field = self.env[current_model]._fields.get(part)
            if field is None:
                if part in ("id", "display_name"):
                    return None
                raise TerpoAiConfidentialityError(
                    _("Domain field '%(model)s.%(field)s' does not exist.", model=current_model, field=part),
                    reason_code=REASON_CODES["invalid_domain_field"],
                )
            if field.relational and field.comodel_name:
                current_model = field.comodel_name
            elif part != field_path.split(".")[-1]:
                raise TerpoAiConfidentialityError(
                    _("Field '%(model)s.%(field)s' is not relational.", model=current_model, field=part),
                    reason_code=REASON_CODES["invalid_domain_field"],
                )
        return field

    def _resolve_domain_policy(self, model_name, field_path, tool=None, operation="search"):
        policy = self.env["terpo.ai.confidential.policy.engine"].resolve_policy(
            model_name,
            field_name=field_path,
            operation=operation,
            tool=tool,
        )
        if policy["decision"] == "block" and policy.get("reason_code") == REASON_CODES["unknown_field"]:
            raise TerpoAiConfidentialityError(
                policy.get("reason") or _("Unknown domain field."),
                reason_code=REASON_CODES["invalid_domain_field"],
            )
        return policy

    def _resolve_order_policy(self, model_name, field_name, tool=None):
        policy = self.env["terpo.ai.confidential.policy.engine"].resolve_policy(
            model_name,
            field_name=field_name,
            operation="sort",
            tool=tool,
        )
        if policy["decision"] == "block" and policy.get("reason_code") == REASON_CODES["unknown_field"]:
            raise TerpoAiConfidentialityError(
                policy.get("reason") or _("Unknown order field."),
                reason_code=REASON_CODES["invalid_order"],
            )
        return policy

    def _resolve_operation_path(self, model_name, field_name, operation, tool=None):
        policy = self.env["terpo.ai.confidential.policy.engine"].resolve_policy(
            model_name,
            field_name=field_name,
            operation=operation,
            tool=tool,
        )
        if policy["decision"] == "block" and policy.get("reason_code") == REASON_CODES["unknown_field"]:
            raise TerpoAiConfidentialityError(
                policy.get("reason") or _("Unknown field."),
                reason_code=REASON_CODES["unknown_field"],
            )
        return policy
