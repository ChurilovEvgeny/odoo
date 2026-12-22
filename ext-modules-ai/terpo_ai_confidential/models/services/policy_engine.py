import copy
import json
import weakref

from odoo import _, api, models

from ..common import (
    GLOBAL_DEFAULT_POLICY_PARAM,
    REASON_CODES,
    WRITE_OPERATIONS,
)

# Per-Environment cache. Environment instances are weak-referenceable and are
# released at the end of the transaction/request. No global policy recordsets
# are stored here.
_POLICY_CACHE = weakref.WeakKeyDictionary()


def _cache(env):
    cache = _POLICY_CACHE.get(env)
    if cache is None:
        cache = {
            "configs": {},
            "resolved": {},
            "tools": {},
            "groups": {},
        }
        _POLICY_CACHE[env] = cache
    return cache


def invalidate_policy_cache(env):
    """Drop cached policy data for the current transaction/request."""
    for cached_env, cache in list(_POLICY_CACHE.items()):
        try:
            same_transaction = cached_env.cr is env.cr
        except Exception:
            same_transaction = False
        if same_transaction:
            cache["configs"].clear()
            cache["resolved"].clear()
            cache["tools"].clear()
            cache["groups"].clear()


class TerpoAiConfidentialPolicyEngine(models.AbstractModel):
    _name = "terpo.ai.confidential.policy.engine"
    _description = "TERPO AI Confidentiality Policy Engine"

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    @api.model
    def get_model_policy(self, model_name):
        """Return the raw, cached confidentiality configuration of a model.

        The returned dictionary is safe to reuse for every field/record of a
        single tool call and never contains business records.
        """
        if not isinstance(model_name, str) or not model_name:
            return self._empty_model_config(None, exists=False)
        cache = _cache(self.env)
        if model_name in cache["configs"]:
            return copy.deepcopy(cache["configs"][model_name])
        config = self._load_model_config(model_name)
        cache["configs"][model_name] = config
        return copy.deepcopy(config)

    @api.model
    def get_field_policy(self, model_name, field_name, operation="read"):
        """Return a structured policy decision for a single field."""
        resolved = self.resolve_policy(model_name, field_name=field_name, operation=operation)
        return resolved

    @api.model
    def get_path_policy(self, model_name, field_path, operation="read", tool=None):
        """Resolve a dotted field path through related models."""
        return self.resolve_policy(
            model_name,
            field_name=field_path,
            operation=operation,
            tool=tool,
        )

    @api.model
    def get_tool_policy(self, tool):
        """Return the Tool Security Contract policy of a tool.

        Tools without an explicit contract are returned with
        ``configured=False`` and are blocked by default.
        """
        if not tool:
            return self._empty_tool_policy(False, REASON_CODES["tool_not_declared"])
        tool_record = self._resolve_tool_record(tool)
        if not tool_record:
            return self._empty_tool_policy(False, REASON_CODES["tool_not_declared"])
        cache = _cache(self.env)
        cache_key = tool_record.id or ("name", tool_record.name)
        if cache_key in cache["tools"]:
            return copy.deepcopy(cache["tools"][cache_key])
        policy = self._load_tool_policy(tool_record)
        cache["tools"][cache_key] = policy
        return copy.deepcopy(policy)

    @api.model
    def resolve_policy(self, model_name, field_name=None, operation="read", tool=None):
        """Resolve the effective confidentiality decision.

        Returns a structured dictionary with ``decision``, ``operation``,
        ``model``, ``field``, ``source``, masking settings and an optional
        refusal reason. ``allow`` never bypasses Odoo ACLs/record rules: those
        are enforced separately by the Access Validator and normal ORM access.
        """
        operation = operation or "read"
        cache = _cache(self.env)
        tool_policy = self.get_tool_policy(tool) if tool else None
        groups_key = self._groups_key()
        global_default = self._global_default_policy()
        cache_key = (
            model_name,
            field_name,
            operation,
            tool_policy["tool_id"] if tool_policy else None,
            tool_policy["contract_id"] if tool_policy else None,
            groups_key,
            global_default,
        )
        if cache_key in cache["resolved"]:
            return copy.deepcopy(cache["resolved"][cache_key])
        result = self._resolve_policy_uncached(
            model_name,
            field_name=field_name,
            operation=operation,
            tool_policy=tool_policy,
            global_default=global_default,
        )
        cache["resolved"][cache_key] = result
        return copy.deepcopy(result)

    @api.model
    def invalidate_cache(self):
        """Public hook used by configuration models after writes."""
        invalidate_policy_cache(self.env)

    # ------------------------------------------------------------------
    # Model configuration loading
    # ------------------------------------------------------------------

    def _empty_model_config(self, model_name, exists=True):
        return {
            "id": False,
            "model": model_name,
            "exists": exists,
            "has_config": False,
            "default_policy": "inherit",
            "read_policy": "inherit",
            "create_policy": "inherit",
            "write_policy": "inherit",
            "unlink_policy": "inherit",
            "profile": "generic",
            "regex": False,
            "replacement": "***",
            "allow_inspection": True,
            "allow_method_execution": True,
            "strict_relations": False,
            "preserve_record_ids": True,
            "allow_group_ids": (),
            "allowed_methods": (),
            "field_map": {},
            "write_date": "",
        }

    def _load_model_config(self, model_name):
        exists = model_name in self.env
        if not exists:
            return self._empty_model_config(model_name, exists=False)
        IrModel = self.env["ir.model"].sudo()
        ir_model = IrModel.search([("model", "=", model_name)], limit=1)
        if not ir_model:
            return self._empty_model_config(model_name, exists=False)
        Config = self.env["terpo.ai.confidential"].sudo()
        config = Config.search([("model_id", "=", ir_model.id)], limit=1)
        if not config:
            return self._empty_model_config(model_name)
        field_lines = self.env["terpo.ai.confidential.field"].sudo().search(
            [("config_id", "=", config.id)]
        )
        field_map = {}
        for line in field_lines:
            field_name = line.field_name or (line.field_id.name if line.field_id else False)
            if not field_name:
                continue
            field_map[field_name] = {
                "id": line.id,
                "field_name": field_name,
                "read_policy": line.read_policy or "inherit",
                "write_policy": line.write_policy or "inherit",
                "search_policy": line.search_policy or "inherit",
                "group_by_policy": line.group_by_policy or "inherit",
                "sort_policy": line.sort_policy or "inherit",
                "aggregate_policy": line.aggregate_policy or "inherit",
                "relation_policy": line.relation_policy or "inherit",
                "preserve_id": bool(line.preserve_id),
                "profile": line.profile or "generic",
                "regex": line.regex or False,
                "replacement": line.replacement or "***",
            }
        return {
            "id": config.id,
            "model": model_name,
            "exists": True,
            "has_config": True,
            "default_policy": config.default_policy or "inherit",
            "read_policy": config.read_policy or "inherit",
            "create_policy": config.create_policy or "inherit",
            "write_policy": config.write_policy or "inherit",
            "unlink_policy": config.unlink_policy or "inherit",
            "profile": config.profile or "generic",
            "regex": config.regex or False,
            "replacement": config.replacement or "***",
            "allow_inspection": bool(config.allow_inspection),
            "allow_method_execution": bool(config.allow_method_execution),
            "strict_relations": bool(config.strict_relations),
            "preserve_record_ids": bool(config.preserve_record_ids),
            "allow_group_ids": tuple(config.allow_group_ids.ids),
            "allowed_methods": tuple(config.method_ids.mapped("name")),
            "field_map": field_map,
            "write_date": str(config.write_date) if config.write_date else "",
        }

    # ------------------------------------------------------------------
    # Tool contract loading
    # ------------------------------------------------------------------

    def _resolve_tool_record(self, tool):
        Tool = self.env["terpo.ai.tool"]
        if isinstance(tool, str):
            return Tool.with_context(active_test=False).sudo().search([("name", "=", tool)], limit=1)
        if isinstance(tool, int):
            return Tool.sudo().browse(tool).exists()
        if hasattr(tool, "_name") and tool._name == "terpo.ai.tool":
            return tool.exists()
        return Tool.browse()

    def _empty_tool_policy(self, configured, reason_code):
        return {
            "tool_id": False,
            "tool_name": False,
            "contract_id": False,
            "configured": False,
            "mode": "declarative",
            "blocked": False,
            "allow_all_models": False,
            "allowed_models": (),
            "allowed_operations": (),
            "allowed_fields": {},
            "allow_all_fields": False,
            "allowed_methods": {},
            "allow_all_methods": False,
            "allow_private_methods": False,
            "constraints": {},
            "active": False,
            "reason_code": reason_code,
        }

    def _load_tool_policy(self, tool_record):
        allowed_fields = {}
        for field_record in tool_record.confidential_allowed_field_ids:
            model_name = field_record.model_id.model if field_record.model_id else False
            if model_name:
                allowed_fields.setdefault(model_name, []).append(field_record.name)
        allowed_methods = {}
        for method_line in tool_record.sudo().confidential_allowed_methods:
            if method_line.wildcard or not method_line.model_id:
                key = "*"
            else:
                key = method_line.model_id.model
            allowed_methods.setdefault(key, []).append(method_line.name)
        try:
            constraints = json.loads(tool_record.confidential_constraints_json or "{}")
            if not isinstance(constraints, dict):
                constraints = {}
        except (TypeError, ValueError):
            constraints = {}
        mode = tool_record.confidential_mode or "declarative"
        allow_all_models = bool(tool_record.confidential_allow_all_models)
        if mode == "restricted":
            allow_all_models = False
        configured = tool_record._is_confidential_contract_configured()
        active = bool(tool_record.confidential_contract_active)
        blocked = bool(tool_record.confidential_blocked)
        reason_code = False
        if not active:
            reason_code = REASON_CODES["tool_blocked"]
        elif blocked:
            reason_code = REASON_CODES["tool_blocked"]
        elif not tool_record._has_confidential_contract_declaration():
            reason_code = REASON_CODES["tool_not_declared"]
            configured = False
        elif not configured:
            reason_code = REASON_CODES["tool_unconfigured"]
        return {
            "tool_id": tool_record.id,
            "tool_name": tool_record.name,
            "contract_id": tool_record.id,
            "configured": configured,
            "mode": mode,
            "blocked": blocked,
            "allow_all_models": allow_all_models,
            "allowed_models": tuple(tool_record.confidential_allowed_model_ids.mapped("model")),
            "allowed_operations": tuple(tool_record._parse_confidential_operations()),
            "allowed_fields": allowed_fields,
            "allow_all_fields": bool(tool_record.confidential_allow_all_fields),
            "allowed_methods": allowed_methods,
            "allow_all_methods": bool(tool_record.confidential_allow_all_methods),
            "allow_private_methods": bool(tool_record.confidential_allow_private_methods),
            "constraints": constraints,
            "active": active,
            "reason_code": reason_code,
        }

    # ------------------------------------------------------------------
    # Resolution
    # ------------------------------------------------------------------

    def _group_key(self):
        # Reading the current user's groups is technical metadata, not business
        # data. Use sudo to keep policy evaluation independent of custom ACLs
        # on res.groups. Do not cache across user/group mutations in the same
        # transaction: the ORM recordset cache is authoritative.
        return tuple(sorted(self.env.user.sudo().groups_id.ids))

    def _groups_key(self):
        return self._group_key()

    def _global_default_policy(self):
        value = (
            self.env["ir.config_parameter"]
            .sudo()
            .get_param(GLOBAL_DEFAULT_POLICY_PARAM, "allow")
        )
        value = (value or "allow").strip().lower()
        if value not in ("allow", "mask", "block"):
            value = "allow"
        return value

    def _is_group_restricted(self, conf):
        allowed_groups = conf.get("allow_group_ids") or ()
        if not allowed_groups:
            return False
        return not bool(set(allowed_groups) & set(self._group_key()))

    def _model_operation_policy(self, conf, operation, global_default):
        """Resolve model-level policy for an operation.

        Returns ``(decision, source, reason_code)``.
        """
        if not conf["exists"]:
            return "block", "model_lookup", REASON_CODES["unknown_model"]
        if not conf["has_config"]:
            if global_default == "mask" and operation in WRITE_OPERATIONS:
                return "block", "global_default", REASON_CODES["operation_blocked"]
            return global_default, "global_default", False
        if self._is_group_restricted(conf):
            return "block", "group_policy", REASON_CODES["group_restricted"]
        if operation == "inspection":
            if not conf.get("allow_inspection", True):
                return "block", "inspection_policy", REASON_CODES["inspection_denied"]
            return "allow", "inspection_policy", False
        if operation == "method_execution":
            if not conf.get("allow_method_execution", False):
                return "block", "method_policy", REASON_CODES["method_execution_denied"]
            return "allow", "method_policy", False

        op_field = f"{operation}_policy"
        if operation not in ("read", "create", "write", "unlink"):
            op_field = "read_policy"
            model_operation = "read"
        else:
            model_operation = operation
        explicit = conf.get(op_field, "inherit")
        if explicit and explicit != "inherit":
            if explicit == "mask" and operation in WRITE_OPERATIONS:
                return "block", "operation_policy", REASON_CODES["operation_blocked"]
            if explicit == "block":
                return "block", "operation_policy", REASON_CODES["operation_blocked"]
            return explicit, "operation_policy", False

        default_policy = conf.get("default_policy") or "inherit"
        if default_policy != "inherit":
            if default_policy == "mask" and operation in WRITE_OPERATIONS:
                return "block", "operation_policy", REASON_CODES["operation_blocked"]
            if default_policy == "block":
                return "block", "inherited_policy", REASON_CODES["model_blocked"]
            return default_policy, "inherited_policy", False

        if global_default == "mask" and operation in WRITE_OPERATIONS:
            return "block", "global_default", REASON_CODES["operation_blocked"]
        return global_default, "global_default", False

    def _field_decision(self, conf, field_name, operation, global_default):
        model_decision, model_source, model_reason = self._model_operation_policy(
            conf, operation, global_default
        )
        if model_decision == "block":
            field_conf = (conf.get("field_map") or {}).get(field_name)
            return "block", model_source, model_reason, field_conf
        if not conf["has_config"] or not conf["field_map"]:
            return model_decision, model_source, model_reason, None
        field_conf = conf["field_map"].get(field_name)
        if not field_conf:
            return model_decision, model_source, model_reason, None

        op_attr_map = {
            "read": "read_policy",
            "create": "write_policy",
            "write": "write_policy",
            "unlink": "write_policy",
            "search": "search_policy",
            "group_by": "group_by_policy",
            "sort": "sort_policy",
            "aggregate": "aggregate_policy",
            "inspection": "read_policy",
            "method_execution": "read_policy",
            "relation": "read_policy",
        }
        op_attr = op_attr_map.get(operation, "read_policy")
        explicit = field_conf.get(op_attr) or "inherit"
        read_like = operation in ("search", "group_by", "sort", "aggregate")
        if read_like and explicit == "inherit":
            # Search/sort/group/aggregate inherit the field read policy, so a
            # masked or blocked field cannot be used as a filter/side channel.
            read_explicit = field_conf.get("read_policy") or "inherit"
            if read_explicit != "inherit":
                if read_explicit == "block":
                    return "block", "field_policy", REASON_CODES["field_blocked"], field_conf
                return read_explicit, "field_policy", False, field_conf
            return model_decision, model_source, model_reason, field_conf
        if explicit != "inherit":
            if explicit == "mask" and operation in WRITE_OPERATIONS:
                return "block", "field_policy", REASON_CODES["field_write_masked"], field_conf
            if explicit == "block":
                return "block", "field_policy", REASON_CODES["field_blocked"], field_conf
            if read_like and explicit == "allow":
                read_explicit = field_conf.get("read_policy") or "inherit"
                if read_explicit in ("block", "mask"):
                    return "block", "field_policy", REASON_CODES["field_blocked"], field_conf
            return explicit, "field_policy", False, field_conf

        # Inherit from the model decision.
        if model_decision == "block":
            return "block", model_source, model_reason, field_conf
        if model_decision == "mask" and operation in WRITE_OPERATIONS:
            return "block", model_source, model_reason, field_conf
        return model_decision, model_source, model_reason, field_conf

    def _resolve_policy_uncached(self, model_name, field_name, operation, tool_policy, global_default):
        base_result = {
            "decision": "block",
            "operation": operation,
            "model": model_name,
            "field": field_name,
            "path": field_name,
            "source": "policy",
            "masking_profile": None,
            "masking_regex": None,
            "masking_replacement": None,
            "relation_policy": "preserve",
            "preserve_id": True,
            "strict_relations": False,
            "preserve_record_ids": True,
            "reason_code": False,
            "reason": False,
            "policy_version": "",
            "field_type": None,
        }
        if not isinstance(model_name, str) or not model_name:
            base_result.update(
                source="model_lookup",
                reason_code=REASON_CODES["unknown_model"],
                reason=_("Model name is required."),
            )
            return base_result

        if tool_policy:
            base_result["policy_version"] = str(
                tool_policy.get("contract_id") or tool_policy.get("tool_id") or ""
            )
            tool_block_reason = self._check_tool_policy(tool_policy, model_name, field_name, operation)
            if tool_block_reason:
                base_result.update(
                    source="tool_contract",
                    reason_code=tool_block_reason[0],
                    reason=tool_block_reason[1],
                )
                return base_result

        conf = self.get_model_policy(model_name)
        base_result["policy_version"] = conf.get("write_date") or base_result["policy_version"]
        base_result["strict_relations"] = conf["strict_relations"]
        base_result["preserve_record_ids"] = conf["preserve_record_ids"]

        if not conf["exists"]:
            base_result.update(
                source="model_lookup",
                reason_code=REASON_CODES["unknown_model"],
                reason=_("Model '%s' does not exist.", model_name),
            )
            return base_result

        model_obj = self.env[model_name]
        if field_name:
            resolved = self._resolve_path(
                conf,
                model_name,
                field_name,
                operation,
                global_default,
                base_result,
            )
            return resolved

        decision, source, reason_code = self._model_operation_policy(
            conf, operation, global_default
        )
        base_result.update(
            decision=decision,
            source=source,
            reason_code=reason_code,
            reason=self._reason_message(reason_code, model_name, None) if reason_code else False,
        )
        if decision == "mask":
            base_result.update(
                masking_profile=conf.get("profile") or "generic",
                masking_regex=conf.get("regex") or None,
                masking_replacement=conf.get("replacement") or "***",
            )
        return base_result

    def _resolve_path(self, conf, model_name, field_path, operation, global_default, base_result):
        if not isinstance(field_path, str) or not field_path:
            base_result.update(
                source="field_lookup",
                reason_code=REASON_CODES["unknown_field"],
                reason=_("Field name is required."),
            )
            return base_result
        if field_path.startswith("_") and field_path not in self.env[model_name]._fields:
            base_result.update(
                source="field_lookup",
                reason_code=REASON_CODES["unknown_field"],
                reason=_("Field '%(model)s.%(field)s' does not exist.", model=model_name, field=field_path),
            )
            return base_result

        current_conf = conf
        current_model = model_name
        parts = [part for part in field_path.split(".") if part]
        if not parts:
            base_result.update(
                source="field_lookup",
                reason_code=REASON_CODES["unknown_field"],
            )
            return base_result

        final_decision = "allow"
        final_source = "model_policy"
        final_reason = False
        final_field_conf = None
        final_field = None
        final_mask_profile = None
        final_mask_regex = None
        final_mask_replacement = None
        final_relation_policy = "preserve"
        final_preserve_id = True

        for index, part in enumerate(parts):
            model_obj = self.env.get(current_model) if current_model in self.env else None
            if model_obj is None:
                base_result.update(
                    source="field_lookup",
                    reason_code=REASON_CODES["unknown_field"],
                    reason=_("Field '%(model)s.%(field)s' does not exist.", model=current_model, field=part),
                )
                return base_result
            if part == "id":
                model_decision, model_source, model_reason = self._model_operation_policy(
                    current_conf, operation, global_default
                )
                if model_decision == "block":
                    base_result.update(
                        decision="block",
                        source=model_source,
                        field=field_path,
                        field_type="integer",
                        reason_code=model_reason,
                        reason=self._reason_message(model_reason, model_name, part),
                    )
                    return base_result
                final_field = model_obj._fields.get("id")
                final_field_conf = None
                if index == len(parts) - 1:
                    final_decision = "allow"
                    final_source = model_source
                    final_reason = False
                    break
                continue
            if part == "display_name":
                rec_name = getattr(model_obj, "_rec_name", None) or "name"
                decision, source, reason_code, field_conf = self._field_decision(
                    current_conf, rec_name, operation, global_default
                )
                if decision == "allow":
                    dep_decision, dep_source, dep_reason, dep_field_conf = self._display_name_dependency_decision(
                        current_conf, model_obj, operation, global_default
                    )
                    if dep_decision in ("block", "mask"):
                        decision, source, reason_code, field_conf = (
                            dep_decision,
                            dep_source,
                            dep_reason,
                            dep_field_conf,
                        )
                final_decision = decision
                final_source = source
                final_reason = reason_code
                final_field_conf = field_conf
                final_field = model_obj._fields.get("display_name")
                final_mask_profile = self._mask_profile(current_conf, field_conf)
                final_mask_regex = self._mask_regex(current_conf, field_conf)
                final_mask_replacement = self._mask_replacement(current_conf, field_conf)
                if decision == "block":
                    break
                continue
            field = model_obj._fields.get(part)
            if field is None:
                if part == "id":
                    model_decision, model_source, model_reason = self._model_operation_policy(
                        current_conf, operation, global_default
                    )
                    if model_decision == "block":
                        base_result.update(
                            decision="block",
                            source=model_source,
                            field=field_path,
                            field_type="integer",
                            reason_code=model_reason,
                            reason=self._reason_message(model_reason, model_name, part),
                        )
                        return base_result
                    continue
                base_result.update(
                    source="field_lookup",
                    reason_code=REASON_CODES["unknown_field"],
                    reason=_("Field '%(model)s.%(field)s' does not exist.", model=current_model, field=part),
                )
                return base_result

            decision, source, reason_code, field_conf = self._field_decision(
                current_conf, part, operation, global_default
            )
            if decision == "allow" and getattr(field, "compute", None) and part != "display_name":
                comp_decision, comp_source, comp_reason, comp_field_conf = self._computed_field_dependency_decision(
                    current_conf, model_obj, field, part, operation, global_default
                )
                if comp_decision == "block":
                    decision, source, reason_code = comp_decision, comp_source, comp_reason
                    field_conf = comp_field_conf or field_conf
                elif comp_decision == "mask":
                    decision, source, reason_code = comp_decision, comp_source, comp_reason
                    field_conf = comp_field_conf or field_conf
            if operation in WRITE_OPERATIONS and decision == "mask":
                decision = "block"
                reason_code = REASON_CODES["field_write_masked"]
            if decision == "block":
                base_result.update(
                    decision="block",
                    source=source,
                    field=field_path,
                    field_type=field.type,
                    reason_code=reason_code,
                    reason=self._reason_message(reason_code, current_model, part),
                )
                return base_result
            if decision == "mask":
                final_decision = "mask"
                final_source = source
                final_field_conf = field_conf
                final_mask_profile = self._mask_profile(current_conf, field_conf)
                final_mask_regex = self._mask_regex(current_conf, field_conf)
                final_mask_replacement = self._mask_replacement(current_conf, field_conf)

            if index == len(parts) - 1:
                final_field = field
                final_field_conf = field_conf or final_field_conf
                if final_decision != "mask":
                    final_decision = decision
                    final_source = source
                    final_reason = reason_code
                relation_policy = self._relation_policy(current_conf, field_conf)
                final_relation_policy = relation_policy
                if field_conf and field_conf.get("preserve_id") is False:
                    final_preserve_id = False
                break

            if not field.relational or not field.comodel_name:
                base_result.update(
                    source="field_lookup",
                    reason_code=REASON_CODES["unknown_field"],
                    reason=_(
                        "Field '%(model)s.%(field)s' is not relational and cannot be traversed.",
                        model=current_model,
                        field=part,
                    ),
                )
                return base_result

            relation_policy = self._relation_policy(current_conf, field_conf)
            if relation_policy == "omit":
                base_result.update(
                    decision="block",
                    source="field_policy",
                    field=field_path,
                    field_type=field.type,
                    reason_code=REASON_CODES["relation_omitted"],
                    reason=self._reason_message(
                        REASON_CODES["relation_omitted"], current_model, part
                    ),
                )
                return base_result
            if relation_policy == "mask":
                final_decision = "mask"
                final_source = "field_policy"
                final_field_conf = field_conf
                final_mask_profile = self._mask_profile(current_conf, field_conf)
                final_mask_regex = self._mask_regex(current_conf, field_conf)
                final_mask_replacement = self._mask_replacement(current_conf, field_conf)

            next_model = field.comodel_name
            next_conf = self.get_model_policy(next_model)
            if not next_conf["exists"]:
                base_result.update(
                    decision="block",
                    source="related_model",
                    field=field_path,
                    field_type=field.type,
                    reason_code=REASON_CODES["related_model_blocked"],
                    reason=self._reason_message(
                        REASON_CODES["related_model_blocked"], next_model, None
                    ),
                )
                return base_result
            next_model_decision, next_source, next_reason = self._model_operation_policy(
                next_conf, operation, global_default
            )
            if next_model_decision == "block":
                base_result.update(
                    decision="block",
                    source="related_model",
                    field=field_path,
                    field_type=field.type,
                    reason_code=next_reason or REASON_CODES["related_model_blocked"],
                    reason=self._reason_message(
                        next_reason or REASON_CODES["related_model_blocked"],
                        next_model,
                        None,
                    ),
                )
                return base_result
            if next_model_decision == "mask" and final_decision == "allow":
                final_decision = "mask"
                final_source = "related_model"
                final_field_conf = field_conf
                final_mask_profile = self._mask_profile(next_conf, None)
                final_mask_regex = self._mask_regex(next_conf, None)
                final_mask_replacement = self._mask_replacement(next_conf, None)
            current_model = next_model
            current_conf = next_conf

        base_result.update(
            decision=final_decision,
            source=final_source,
            field=field_path,
            path=field_path,
            field_type=final_field.type if final_field is not None else None,
            reason_code=final_reason,
            reason=self._reason_message(final_reason, model_name, field_path) if final_reason else False,
            masking_profile=final_mask_profile if final_decision == "mask" else None,
            masking_regex=final_mask_regex if final_decision == "mask" else None,
            masking_replacement=final_mask_replacement if final_decision == "mask" else None,
            relation_policy=final_relation_policy,
            preserve_id=final_preserve_id,
            strict_relations=conf["strict_relations"],
            preserve_record_ids=conf["preserve_record_ids"],
        )
        return base_result

    def _get_field_dependency_paths(self, model_obj, field):
        try:
            depends, _context = field.get_depends(model_obj)
        except Exception:
            depends = ()
        if not depends:
            depends = getattr(field, "_depends", None) or getattr(field, "depends", None) or ()
        return [dependency for dependency in depends if isinstance(dependency, str)]

    def _dependency_decision(self, model_obj, dependency, conf, operation, global_default):
        current_model_obj = model_obj
        current_conf = conf
        parts = [part for part in dependency.split(".") if part]
        for index, part in enumerate(parts):
            if part in ("id", "display_name"):
                if part == "display_name":
                    rec_name = getattr(current_model_obj, "_rec_name", None) or "name"
                    decision, source, reason_code, dep_conf = self._field_decision(
                        current_conf, rec_name, operation, global_default
                    )
                    if decision in ("block", "mask"):
                        return decision, source, reason_code, dep_conf
                continue
            field = current_model_obj._fields.get(part)
            if field is None:
                if current_conf.get("field_map"):
                    return "block", "field_policy", REASON_CODES["field_blocked"], None
                return "allow", "inherited_policy", False, None
            decision, source, reason_code, dep_conf = self._field_decision(
                current_conf, part, operation, global_default
            )
            if decision == "block":
                return decision, source, reason_code, dep_conf
            if decision == "mask":
                return decision, source, reason_code, dep_conf
            if index < len(parts) - 1:
                if not field.relational or not field.comodel_name or field.comodel_name not in self.env:
                    if current_conf.get("field_map"):
                        return "block", "field_policy", REASON_CODES["field_blocked"], None
                    return "allow", "inherited_policy", False, None
                current_model_obj = self.env[field.comodel_name]
                current_conf = self.get_model_policy(field.comodel_name)
                related_decision, related_source, related_reason = self._model_operation_policy(
                    current_conf, operation, global_default
                )
                if related_decision == "block":
                    return (
                        "block",
                        "related_model",
                        related_reason or REASON_CODES["related_model_blocked"],
                        None,
                    )
                if related_decision == "mask":
                    return "mask", "related_model", False, None
        return "allow", "inherited_policy", False, None

    def _computed_field_dependency_decision(self, conf, model_obj, field, field_name, operation, global_default):
        """Protect computed fields whose dependencies are confidential.

        Dependencies are resolved through Odoo's field metadata (including
        related-model paths). If dependencies cannot be determined reliably,
        fail closed when the model contains field policies.
        """
        dependency_paths = self._get_field_dependency_paths(model_obj, field)
        if not dependency_paths:
            if conf.get("field_map"):
                return "block", "field_policy", REASON_CODES["field_blocked"], None
            return "allow", "inherited_policy", False, None
        for dependency in dependency_paths:
            root_field = dependency.split(".")[0]
            if root_field in (field_name, "id", "display_name"):
                continue
            decision, source, reason_code, dep_conf = self._dependency_decision(
                model_obj, dependency, conf, operation, global_default
            )
            if decision == "block":
                return decision, source, reason_code, dep_conf
            if decision == "mask":
                return decision, source, reason_code, dep_conf
        return "allow", "inherited_policy", False, None

    def _display_name_dependency_decision(self, conf, model_obj, operation, global_default):
        field = model_obj._fields.get("display_name")
        if field is None:
            return "allow", "field_policy", False, None
        dependency_paths = self._get_field_dependency_paths(model_obj, field)
        if not dependency_paths:
            if getattr(field, "compute", None) and conf.get("field_map"):
                for field_name in conf["field_map"]:
                    decision, source, reason_code, field_conf = self._field_decision(
                        conf, field_name, operation, global_default
                    )
                    if decision in ("block", "mask"):
                        return decision, source, reason_code, field_conf
            return "allow", "field_policy", False, None
        for dependency in dependency_paths:
            root_field = dependency.split(".")[0]
            if root_field in ("display_name", "id"):
                continue
            decision, source, reason_code, field_conf = self._dependency_decision(
                model_obj, dependency, conf, operation, global_default
            )
            if decision == "block":
                return decision, source, reason_code, field_conf
            if decision == "mask":
                return decision, source, reason_code, field_conf
        return "allow", "field_policy", False, None

    def _check_tool_policy(self, tool_policy, model_name, field_name, operation):
        if not tool_policy.get("configured"):
            reason_code = tool_policy.get("reason_code") or REASON_CODES["tool_unconfigured"]
            return reason_code, self._reason_message(reason_code, model_name, field_name)
        if tool_policy.get("blocked") or not tool_policy.get("active"):
            return REASON_CODES["tool_blocked"], self._reason_message(
                REASON_CODES["tool_blocked"], model_name, field_name
            )
        allowed_models = tool_policy.get("allowed_models") or ()
        if model_name and not tool_policy.get("allow_all_models") and model_name not in allowed_models:
            return REASON_CODES["tool_model_denied"], self._reason_message(
                REASON_CODES["tool_model_denied"], model_name, field_name
            )
        allowed_ops = tool_policy.get("allowed_operations") or ()
        op_aliases = {
            "inspection": ("inspection", "read"),
            "method_execution": ("method_execution", "execute"),
            "search": ("search", "read", "write", "create", "unlink"),
            "sort": ("sort", "read", "write", "create", "unlink"),
            "group_by": ("group_by", "read"),
            "aggregate": ("aggregate", "read"),
            "relation": ("relation", "read"),
        }
        acceptable_ops = op_aliases.get(operation, (operation,))
        if allowed_ops and not any(op in allowed_ops for op in acceptable_ops):
            return REASON_CODES["tool_operation_denied"], self._reason_message(
                REASON_CODES["tool_operation_denied"], model_name, field_name
            )
        if field_name and model_name and not tool_policy.get("allow_all_fields"):
            allowed_fields = tool_policy.get("allowed_fields") or {}
            root_field = field_name.split(".")[0]
            if allowed_fields and root_field != "id":
                per_model = allowed_fields.get(model_name)
                if not isinstance(per_model, list) or root_field not in per_model:
                    return REASON_CODES["tool_field_denied"], self._reason_message(
                        REASON_CODES["tool_field_denied"], model_name, field_name
                    )
        return None

    def _mask_profile(self, conf, field_conf):
        if field_conf and field_conf.get("profile") and field_conf.get("profile") != "inherit":
            return field_conf["profile"]
        return conf.get("profile") or "generic"

    def _mask_regex(self, conf, field_conf):
        if field_conf and field_conf.get("regex"):
            return field_conf.get("regex")
        return conf.get("regex") or None

    def _mask_replacement(self, conf, field_conf):
        if field_conf and field_conf.get("replacement"):
            return field_conf.get("replacement")
        return conf.get("replacement") or "***"

    def _relation_policy(self, conf, field_conf):
        if field_conf:
            relation = field_conf.get("relation_policy") or "inherit"
            if relation != "inherit":
                return relation
        if conf.get("strict_relations"):
            return "omit"
        return "preserve"

    def _reason_message(self, reason_code, model_name, field_name):
        if not reason_code:
            return False
        if reason_code == REASON_CODES["unknown_model"]:
            return _("Model '%s' does not exist or is not accessible for AI.", model_name)
        if reason_code == REASON_CODES["model_blocked"]:
            return _("AI access to model '%s' is blocked by the confidentiality policy.", model_name)
        if reason_code == REASON_CODES["operation_blocked"]:
            return _("Operation is blocked for model '%(model)s'.", model=model_name)
        if reason_code == REASON_CODES["field_blocked"]:
            return _("AI access to confidential field '%(model)s.%(field)s' is restricted.", model=model_name, field=field_name)
        if reason_code == REASON_CODES["field_write_masked"]:
            return _("Masking is not allowed for write operations on field '%(model)s.%(field)s'.", model=model_name, field=field_name)
        if reason_code == REASON_CODES["group_restricted"]:
            return _("AI access is restricted by user groups for model '%s'.", model_name)
        if reason_code == REASON_CODES["tool_model_denied"]:
            return _("The tool is not allowed to access model '%s'.", model_name)
        if reason_code == REASON_CODES["tool_operation_denied"]:
            return _("The tool is not allowed to perform this operation.")
        if reason_code == REASON_CODES["tool_field_denied"]:
            return _("The tool is not allowed to access field '%(model)s.%(field)s'.", model=model_name, field=field_name)
        if reason_code == REASON_CODES["tool_unconfigured"]:
            return _("The tool has no configured confidentiality contract.")
        if reason_code == REASON_CODES["tool_not_declared"]:
            return _("The tool has no confidentiality contract and is blocked by default.")
        if reason_code == REASON_CODES["tool_blocked"]:
            return _("The tool is blocked by the confidentiality contract.")
        if reason_code == REASON_CODES["unknown_field"]:
            return _("Field '%(model)s.%(field)s' does not exist.", model=model_name, field=field_name)
        if reason_code == REASON_CODES["related_model_blocked"]:
            return _("AI access to related model '%s' is restricted.", model_name)
        if reason_code == REASON_CODES["relation_omitted"]:
            return _("Related records are omitted by the confidentiality policy.")
        return _("Access is blocked by the confidentiality policy.")
