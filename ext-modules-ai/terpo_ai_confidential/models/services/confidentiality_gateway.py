import copy
import time

from odoo import _, api, models
from odoo.exceptions import AccessError, UserError

from ..common import MAX_STRING_LENGTH, REASON_CODES, TerpoAiConfidentialityError


class TerpoAiConfidentialityGateway(models.AbstractModel):
    _name = "terpo.ai.confidentiality.gateway"
    _description = "TERPO AI Confidentiality Gateway"

    # ------------------------------------------------------------------
    # Tool execution
    # ------------------------------------------------------------------

    @api.model
    def execute_tool(self, tool, parameters, execution_context=None, channel=None):
        """Validate, execute and sanitize an AI tool call.

        Returns ``display_result`` (UI only), ``llm_result`` (LLM only),
        ``llm_redacted`` and ``security_status``. Blocked or unsanitizable
        calls raise before returning any business data to the LLM.
        """
        tool_record = self._resolve_tool(tool)
        if not tool_record:
            error = TerpoAiConfidentialityError(
                _("Tool is not available."),
                reason_code=REASON_CODES["tool_not_declared"],
            )
            self._audit_blocked(error, tool=None, source=channel or "execute")
            raise error
        if not isinstance(parameters, dict):
            error = TerpoAiConfidentialityError(
                _("Tool parameters must be a dictionary."),
                reason_code=REASON_CODES["invalid_tool_parameters"],
            )
            self._audit_blocked(
                error,
                tool=tool_record,
                source=channel or "execute",
                thread=self._thread_from_context(execution_context),
            )
            raise error

        source = channel or "execute"
        thread = self._thread_from_context(execution_context)
        model_name, operation = self._tool_model_and_operation(tool_record, parameters)
        started = time.monotonic()
        validator = self.env["terpo.ai.confidential.access.validator"]
        try:
            validator.validate_tool_call(tool_record, parameters)
        except TerpoAiConfidentialityError as error:
            self._audit_blocked(
                error,
                tool=tool_record,
                model_name=model_name,
                operation=operation,
                source=source,
                thread=thread,
                duration_ms=time.monotonic() - started,
                parameters=parameters,
            )
            raise

        # Execute and sanitize inside one savepoint: if sanitization fails after
        # a write/create/unlink, the business operation must be rolled back and
        # must not look like a harmless validation error.
        phase = "execution"
        try:
            with self.env.cr.savepoint():
                raw_result = tool_record.with_context(
                    terpo_ai_gateway_internal=True
                ).execute(parameters, execution_context=execution_context)
                phase = "sanitizer"
                llm_result = self._sanitize_tool_result(
                    tool_record, parameters, raw_result
                )
        except (TerpoAiConfidentialityError, AccessError, UserError) as error:
            if phase == "sanitizer":
                if isinstance(error, TerpoAiConfidentialityError):
                    safe_error = error
                else:
                    safe_error = TerpoAiConfidentialityError(
                        _("Tool result sanitization failed; data is not returned to the LLM."),
                        reason_code=REASON_CODES["sanitization_failed"],
                    )
                self._audit_blocked(
                    safe_error,
                    tool=tool_record,
                    model_name=model_name,
                    operation=operation,
                    source=source,
                    thread=thread,
                    duration_ms=time.monotonic() - started,
                    parameters=parameters,
                    event_type="sanitizer",
                )
                raise safe_error from error
            reason_code = getattr(error, "reason_code", None) or REASON_CODES[
                "tool_execution_denied"
            ]
            self._audit_blocked(
                error,
                tool=tool_record,
                model_name=model_name,
                operation=operation,
                source=source,
                thread=thread,
                duration_ms=time.monotonic() - started,
                parameters=parameters,
            )
            # Keep the machine reason code for non-confidential errors.
            if not isinstance(error, TerpoAiConfidentialityError):
                error.reason_code = reason_code
            raise
        except Exception as error:
            if phase == "sanitizer":
                safe_error = TerpoAiConfidentialityError(
                    _("Tool result sanitization failed; data is not returned to the LLM."),
                    reason_code=REASON_CODES["sanitization_failed"],
                )
            else:
                safe_error = TerpoAiConfidentialityError(
                    _("Tool execution failed."),
                    reason_code=REASON_CODES["tool_execution_denied"],
                )
            self._audit_blocked(
                safe_error,
                tool=tool_record,
                model_name=model_name,
                operation=operation,
                source=source,
                thread=thread,
                duration_ms=time.monotonic() - started,
                parameters=parameters,
                event_type="sanitizer" if phase == "sanitizer" else "tool_call",
            )
            raise safe_error from error

        try:
            # UI/history must not persist raw confidential payloads.  The raw
            # result stays available only inside this method for difference
            # detection; both UI and LLM receive the sanitized payload.
            display_result = copy.deepcopy(llm_result)
        except Exception:
            display_result = llm_result
        llm_redacted = llm_result != raw_result
        security_status = "masked" if llm_redacted else "allowed"
        decision = "masked" if llm_redacted else "allowed"
        duration_ms = int((time.monotonic() - started) * 1000)
        self.env["terpo.ai.confidential.audit.service"].log(
            decision,
            model_name=model_name,
            operation=operation,
            tool=tool_record,
            thread=thread,
            reason_code="result_masked" if llm_redacted else False,
            field_names=self._field_names(parameters),
            source=source,
            duration_ms=duration_ms,
            policy_version=self._policy_version(model_name),
            event_type="tool_call",
        )
        return {
            "display_result": display_result,
            "llm_result": llm_result,
            "llm_redacted": llm_redacted,
            "security_status": security_status,
        }

    # ------------------------------------------------------------------
    # Context / prompt sanitization
    # ------------------------------------------------------------------

    @api.model
    def sanitize_context(self, context, thread=None, model_name=None):
        """Sanitize the full Thread Context before it is sent to an LLM."""
        original = context or {}
        sanitized = dict(original)
        thread_model = model_name or (getattr(thread, "model", None) if thread else None)
        if thread_model and thread_model not in self.env:
            thread_model = None

        related_record = sanitized.get("related_record")
        record = getattr(related_record, "_record", None)
        if not record and isinstance(related_record, models.BaseModel):
            record = related_record
        if record:
            if isinstance(related_record, models.BaseModel):
                sanitized["related_record"] = self.env[
                    "terpo.ai.thread"
                ]._get_related_record_proxy(related_record)
            model_name = record._name or thread_model
        else:
            model_name = thread_model

        if record:
            proxy = sanitized.get("related_record")
            if not hasattr(proxy, "_record"):
                proxy = self.env["terpo.ai.thread"]._get_related_record_proxy(record)
                sanitized["related_record"] = proxy
            if "related_display_name" in sanitized or record:
                try:
                    sanitized["related_display_name"] = record.display_name
                except Exception:
                    sanitized["related_display_name"] = None
            if "related_res_id" in sanitized or record:
                sanitized["related_res_id"] = record.id
        if sanitized.get("related_model") and (
            not isinstance(sanitized.get("related_model"), str)
            or sanitized.get("related_model") not in self.env
        ):
            sanitized["related_model"] = None
        if sanitized.get("related_model_name") and (
            not isinstance(sanitized.get("related_model_name"), str)
            or sanitized.get("related_model_name") not in self.env
        ):
            sanitized["related_model_name"] = None
        if sanitized.get("related_model_id") and (
            not isinstance(sanitized.get("related_model_id"), str)
            or sanitized.get("related_model_id") not in self.env
        ):
            sanitized["related_model_id"] = None

        sanitized = self.sanitize_prompt_values(sanitized, model_name=model_name)
        try:
            changed = sanitized != original
        except Exception:
            changed = True
        if changed:
            self.env["terpo.ai.confidential.audit.service"].log(
                "masked",
                model_name=model_name,
                operation="sanitize_context",
                thread=thread,
                reason_code="context_masked",
                source="thread",
                event_type="context",
            )
        return sanitized

    @api.model
    def sanitize_prompt_values(self, values, model_name=None):
        """Sanitize prompt arguments, dynamic defaults and Jinja context."""
        original = values
        model_obj = None
        if model_name and model_name in self.env:
            model_obj = self.env[model_name]
        try:
            sanitized = self._sanitize_prompt_value(
                values, model_name, model_obj, depth=0
            )
        except TerpoAiConfidentialityError as error:
            self.env["terpo.ai.confidential.audit.service"].log_sanitizer_error(
                error,
                model_name=model_name,
                operation="sanitize_prompt_values",
                source="prompt",
                event_type="prompt",
            )
            raise
        try:
            changed = sanitized != original
        except Exception:
            changed = True
        if changed:
            self.env["terpo.ai.confidential.audit.service"].log(
                "masked",
                model_name=model_name,
                operation="sanitize_prompt_values",
                reason_code="prompt_masked",
                source="prompt",
                event_type="prompt",
            )
        return sanitized

    @api.model
    def sanitize_provider_messages(self, messages, model_name=None):
        """Final provider-boundary sanitization for message payloads.

        Free-form conversation text is preserved (it is user/system text), but
        structured content and tool results are re-sanitized against the
        current policy.  This makes policy changes apply to already stored
        thread tool results as well.
        """
        if not isinstance(messages, list):
            if isinstance(messages, str):
                return self._mask_provider_free_text(messages)
            return self.sanitize_provider_payload(messages, model_name=model_name)
        result = []
        for message in messages:
            if not isinstance(message, dict):
                result.append(self._mask_provider_free_text(message))
                continue
            clean = dict(message)
            role = clean.get("role")
            content = clean.get("content")
            if isinstance(content, str):
                if role == "tool":
                    clean["content"] = self._sanitize_provider_tool_content(
                        content, model_name
                    )
            elif isinstance(content, list):
                clean["content"] = [
                    self._sanitize_provider_content_item(item, model_name)
                    for item in content
                ]
            elif isinstance(content, dict):
                clean["content"] = self.sanitize_provider_payload(
                    content, model_name=model_name
                )
            result.append(clean)
        return result

    @api.model
    def sanitize_provider_payload(self, payload, model_name=None):
        """Sanitize a structured provider payload (messages or generate input)."""
        if isinstance(payload, list):
            if payload and all(isinstance(item, dict) and "role" in item for item in payload):
                return self.sanitize_provider_messages(payload, model_name=model_name)
            if not model_name or model_name not in self.env:
                return payload
            return self.env["terpo.ai.confidential.data.sanitizer"].sanitize(
                payload, model_name=model_name, operation="read", strict=False
            )
        if isinstance(payload, dict):
            if "role" in payload and "content" in payload:
                return self.sanitize_provider_messages([payload], model_name=model_name)[0]
            if not model_name or model_name not in self.env:
                return payload
            return self.env["terpo.ai.confidential.data.sanitizer"].sanitize(
                payload, model_name=model_name, operation="read", strict=False
            )
        if isinstance(payload, str):
            return self.sanitize_provider_texts([payload], model_name=model_name)[0]
        return self._mask_provider_free_text(payload)

    @api.model
    def sanitize_provider_texts(self, texts, model_name=None):
        """Sanitize free-form texts sent to embedding/generation endpoints."""
        if isinstance(texts, str):
            texts = [texts]
        if not isinstance(texts, (list, tuple)):
            return texts
        sanitizer = self.env["terpo.ai.confidential.data.sanitizer"]
        engine = self.env["terpo.ai.confidential.policy.engine"]
        masking = self.env["terpo.ai.confidential.masking.engine"]
        model_policy = None
        if model_name and model_name in self.env:
            model_policy = engine.resolve_policy(model_name, operation="read")
            if model_policy["decision"] == "block":
                raise TerpoAiConfidentialityError(
                    model_policy.get("reason")
                    or _("Access to model '%s' is blocked.", model_name),
                    reason_code=model_policy.get("reason_code") or REASON_CODES["model_blocked"],
                )
        if not model_policy:
            # Without an explicit model context free-form text is trusted user
            # input (chat/embedding/generation prompt text), not Odoo field data.
            return list(texts)
        out = []
        for value in texts:
            if not isinstance(value, str):
                out.append(value)
                continue
            sanitizer._check_string(value)
            if model_policy and model_policy["decision"] == "mask":
                out.append(
                    masking.mask_string(
                        value,
                        model_policy.get("masking_profile") or "generic",
                        model_policy.get("masking_regex"),
                        model_policy.get("masking_replacement"),
                    )
                )
            else:
                out.append(value)
        return out

    @api.model
    def sanitize_external_payload(self, payload, schema=None, tool=None):
        """Sanitize an external/MCP payload using an explicit trusted schema."""
        tool_record = self._resolve_tool(tool)
        schema = schema or {}
        model_name = schema.get("model") or schema.get("model_name")
        fields = schema.get("fields")
        if not model_name and tool_record and tool_record.decorator_model:
            model_name = tool_record.decorator_model
        if not model_name and tool_record:
            tool_policy = self.env["terpo.ai.confidential.policy.engine"].get_tool_policy(tool_record)
            contract_schema = (tool_policy.get("constraints") or {}).get("schema")
            if isinstance(contract_schema, dict):
                model_name = contract_schema.get("model")
                if fields is None:
                    fields = contract_schema.get("fields")
        if not model_name or model_name not in self.env:
            error = TerpoAiConfidentialityError(
                _("External payload schema is unknown; the payload is blocked."),
                reason_code=REASON_CODES["unknown_schema"],
            )
            self._audit_blocked(
                error,
                tool=tool_record,
                source="external",
                event_type="sanitizer",
            )
            raise error
        sanitizer = self.env["terpo.ai.confidential.data.sanitizer"]
        try:
            if isinstance(payload, list) and schema.get("rows"):
                sanitized = sanitizer.sanitize_rows(
                    model_name, payload, fields=fields, tool=tool_record
                )
            else:
                sanitized = sanitizer.sanitize(
                    payload,
                    model_name=model_name,
                    fields=fields,
                    operation="read",
                    tool=tool_record,
                    strict=schema.get("strict", True),
                )
        except TerpoAiConfidentialityError as error:
            self.env["terpo.ai.confidential.audit.service"].log_sanitizer_error(
                error,
                model_name=model_name,
                operation="sanitize_external_payload",
                tool=tool_record,
                source="external",
                event_type="sanitizer",
            )
            raise
        changed = sanitized != payload
        self.env["terpo.ai.confidential.audit.service"].log(
            "masked" if changed else "allowed",
            model_name=model_name,
            operation="sanitize_external_payload",
            tool=tool_record,
            reason_code="payload_masked" if changed else False,
            field_names=fields,
            source="external",
            policy_version=self._policy_version(model_name),
            event_type="tool_call",
        )
        return sanitized

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _as_dict(self, value):
        if value is None:
            return {}
        if isinstance(value, dict):
            return value
        if hasattr(value, "model_dump"):
            return value.model_dump()
        if isinstance(value, str):
            try:
                import json

                parsed = json.loads(value)
                return parsed if isinstance(parsed, dict) else {}
            except (TypeError, ValueError):
                return {}
        return {}

    def _sanitize_tool_result(self, tool, parameters, result):
        params = self._as_dict(parameters)
        implementation = tool.implementation
        model_name = params.get("model") or params.get("model_name") or tool.decorator_model
        sanitizer = self.env["terpo.ai.confidential.data.sanitizer"]
        if implementation == "odoo_record_retriever":
            return sanitizer.sanitize_rows(
                model_name, result, fields=params.get("fields"), tool=tool
            )
        if implementation == "odoo_record_creator":
            return sanitizer.sanitize_record_summaries(model_name, result, tool=tool)
        if implementation == "odoo_record_updater":
            return sanitizer.sanitize_record_summaries(model_name, result, tool=tool)
        if implementation == "odoo_record_unlinker":
            return sanitizer.sanitize_record_summaries(
                model_name, result, list_key="deleted_records", tool=tool
            )
        if implementation == "odoo_model_inspector":
            return sanitizer.sanitize_model_metadata(model_name, result, tool=tool)
        if implementation == "odoo_model_method_executor":
            return sanitizer.sanitize(result, model_name=model_name, tool=tool)
        if implementation == "function" and tool.decorator_model:
            return sanitizer.sanitize(result, model_name=tool.decorator_model, tool=tool)
        if implementation == "function":
            tool_policy = self.env["terpo.ai.confidential.policy.engine"].get_tool_policy(tool)
            if tool_policy.get("mode") == "trusted":
                return sanitizer.sanitize_untrusted_generic(result, tool=tool)
            raise TerpoAiConfidentialityError(
                _("Custom tool '%s' has no declared schema and its result cannot be sanitized.", tool.name),
                reason_code=REASON_CODES["tool_model_denied"],
            )
        raise TerpoAiConfidentialityError(
            _("Tool implementation '%s' is not supported by the sanitizer.", implementation),
            reason_code=REASON_CODES["unknown_implementation"],
        )

    def _sanitize_prompt_value(self, value, model_name, model_obj, depth):
        if depth > 8:
            raise TerpoAiConfidentialityError(
                _("The prompt context nesting depth exceeds the allowed limit."),
                reason_code=REASON_CODES["limit_exceeded"],
            )
        if isinstance(value, models.BaseModel):
            return self.env["terpo.ai.thread"]._get_related_record_proxy(value)
        if isinstance(value, list):
            return [
                self._sanitize_prompt_value(item, model_name, model_obj, depth + 1)
                for item in value
            ]
        if isinstance(value, tuple):
            return [
                self._sanitize_prompt_value(item, model_name, model_obj, depth + 1)
                for item in value
            ]
        if isinstance(value, dict):
            return self._sanitize_prompt_mapping(value, model_name, model_obj, depth)
        if isinstance(value, str):
            if len(value) > MAX_STRING_LENGTH:
                raise TerpoAiConfidentialityError(
                    _("A prompt value exceeds the allowed length."),
                    reason_code=REASON_CODES["limit_exceeded"],
                )
            if model_obj is None:
                return value
            return self._mask_prompt_scalar(value)
        if model_obj is None:
            return value
        return self._mask_prompt_scalar(value)

    def _mask_prompt_scalar(self, value):
        if value is None or value is False:
            return value
        if isinstance(value, bool):
            return "***"
        if isinstance(value, str):
            if len(value) > MAX_STRING_LENGTH:
                raise TerpoAiConfidentialityError(
                    _("A prompt value exceeds the allowed length."),
                    reason_code=REASON_CODES["limit_exceeded"],
                )
            return self.env["terpo.ai.confidential.masking.engine"].mask_string(
                value, "generic"
            )
        return "***"

    def _mask_provider_free_text(self, value):
        """Fail-closed masking for non-message free-form provider values."""
        if value is None or value is False:
            return value
        if isinstance(value, str):
            return self.env["terpo.ai.confidential.masking.engine"].mask_string(
                value, "generic"
            )
        return "***"

    def _sanitize_provider_tool_content(self, content, model_name):
        sanitizer = self.env["terpo.ai.confidential.data.sanitizer"]
        try:
            import json

            parsed = json.loads(content)
        except Exception:
            # Stored thread content may already be truncated or be a plain
            # textual fallback; it was sanitized before storage.
            return content
        if (
            isinstance(parsed, dict)
            and set(parsed.keys()) == {"error"}
            and isinstance(parsed.get("error"), str)
        ):
            # Generic tool failure marker (e.g. unavailable result) is not
            # business data and must remain readable to the model.
            return content
        if not model_name or model_name not in self.env:
            # Threads without a related model cannot be re-evaluated; stored
            # tool results were already sanitized by the Gateway before being
            # persisted.  Do not double-mask them with a generic profile.
            return content
        sanitized = sanitizer.sanitize(
            parsed, model_name=model_name, operation="read", strict=False
        )
        import json

        return json.dumps(
            sanitized, default=str, ensure_ascii=False, separators=(",", ":")
        )

    def _sanitize_provider_content_item(self, item, model_name):
        if isinstance(item, dict):
            if item.get("type") == "text":
                # Conversation text stays intact; it was produced by a user or
                # an assistant, not read as an Odoo field.
                return dict(item)
            return dict(item)
        return self._mask_provider_free_text(item)

    def _sanitize_prompt_mapping(self, values, model_name, model_obj, depth):
        result = {}
        if not isinstance(values, dict):
            return values
        sanitizer = self.env["terpo.ai.confidential.data.sanitizer"]
        field_values = {}
        field_keys = {}
        if model_obj is not None:
            for key, value in values.items():
                if key in ("related_record",):
                    continue
                field_name = None
                if not isinstance(key, str):
                    continue
                if key.startswith("record_"):
                    field_name = key[len("record_"):]
                elif key in model_obj._fields or key in ("id", "display_name"):
                    field_name = key
                if not field_name:
                    continue
                if field_name == "display_name":
                    result[key] = sanitizer.sanitize_display_name(model_name, value)
                elif field_name == "id" and not isinstance(value, dict):
                    result[key] = self._sanitize_record_id(model_name, value)
                elif field_name in model_obj._fields:
                    field_values.setdefault(field_name, value)
                    field_keys.setdefault(field_name, []).append(key)
        if field_values:
            sanitized_payload = sanitizer.sanitize(
                field_values,
                model_name=model_name,
                fields=list(field_values.keys()),
                operation="read",
                strict=False,
            )
            for field_name, keys in field_keys.items():
                if field_name in sanitized_payload:
                    for key in keys:
                        result[key] = sanitized_payload[field_name]
                else:
                    for key in keys:
                        result.pop(key, None)

        metadata_keys = {
            "thread_id",
            "is_test",
            "related_model",
            "related_model_name",
            "related_model_id",
            "related_record_missing",
            "_related_record_help",
        }
        trusted_text_keys = {
            "topic",
            "text",
            "question",
            "user",
            "user_input",
            "user_prompt",
            "content",
            "message",
            "prompt",
        }
        strict_model = False
        if model_obj is not None:
            conf = self.env["terpo.ai.confidential.policy.engine"].get_model_policy(model_name)
            strict_model = bool(conf.get("has_config"))
        for key, value in values.items():
            if key in result:
                continue
            if key == "related_record":
                record = getattr(value, "_record", None)
                if record:
                    result[key] = value
                elif isinstance(value, models.BaseModel):
                    result[key] = self.env["terpo.ai.thread"]._get_related_record_proxy(value)
                elif isinstance(value, dict):
                    result[key] = self._sanitize_prompt_mapping(
                        value, model_name, model_obj, depth + 1
                    )
                else:
                    result[key] = value
                continue
            if model_obj is not None and isinstance(key, str) and (
                key in model_obj._fields or key.startswith("record_")
            ):
                # Unknown record_* keys are dropped; known fields were handled
                # above.  Never pass them through raw.
                continue
            if key == "related_display_name":
                if model_obj is not None:
                    result[key] = sanitizer.sanitize_display_name(model_name, value)
                else:
                    result[key] = value
                continue
            if key == "related_res_id":
                if model_obj is not None:
                    result[key] = self._sanitize_record_id(model_name, value)
                else:
                    result[key] = value
                continue
            if key in metadata_keys:
                if key in ("related_model", "related_model_name", "related_model_id"):
                    if isinstance(value, str) and value in self.env:
                        result[key] = value
                    else:
                        result[key] = None
                else:
                    result[key] = value
                continue
            if key in ("_model", "model_name", "model"):
                result[key] = self._mask_prompt_scalar(value)
                continue
            if not strict_model or key in trusted_text_keys:
                if isinstance(value, (dict, list, tuple)):
                    result[key] = self._sanitize_prompt_value(
                        value, model_name, model_obj, depth + 1
                    )
                else:
                    result[key] = value
                continue
            if isinstance(value, (dict, list, tuple)):
                result[key] = self._sanitize_prompt_value(
                    value, model_name, model_obj, depth + 1
                )
            else:
                result[key] = self._mask_prompt_scalar(value)
        return result

    def _sanitize_record_id(self, model_name, value):
        if value in (None, False) or not isinstance(value, int):
            return value
        engine = self.env["terpo.ai.confidential.policy.engine"]
        policy = engine.resolve_policy(model_name, operation="read")
        if policy.get("decision") == "block":
            return None
        conf = engine.get_model_policy(model_name)
        if conf.get("preserve_record_ids", True):
            return value
        return self.env[
            "terpo.ai.confidential.data.sanitizer"
        ]._pseudonymize_id(model_name, value)

    def _resolve_tool(self, tool):
        if not tool:
            return False
        if isinstance(tool, str):
            return self.env["terpo.ai.tool"].with_context(active_test=False).sudo().search(
                [("name", "=", tool)], limit=1
            )
        if isinstance(tool, int):
            return self.env["terpo.ai.tool"].sudo().browse(tool).exists()
        if hasattr(tool, "_name") and tool._name == "terpo.ai.tool":
            return tool.exists()
        return False

    def _thread_from_context(self, execution_context):
        if isinstance(execution_context, dict):
            thread = execution_context.get("thread")
            if hasattr(thread, "_name") and thread._name == "terpo.ai.thread":
                return thread
            message = execution_context.get("message")
            if hasattr(message, "_name") and message._name == "mail.message":
                return getattr(message, "thread_id", False)
            if execution_context.get("thread_id"):
                return self.env["terpo.ai.thread"].browse(execution_context["thread_id"]).exists()
        return False

    def _tool_model_and_operation(self, tool, parameters):
        model_name = parameters.get("model") or parameters.get("model_name") or tool.decorator_model
        if not isinstance(model_name, str):
            model_name = None
        return model_name, tool.get_security_operation_type()

    def _field_names(self, parameters):
        if not isinstance(parameters, dict):
            return []
        fields = parameters.get("fields")
        if isinstance(fields, (list, tuple)):
            return list(fields)
        values = parameters.get("values")
        if isinstance(values, dict):
            return list(values.keys())
        records = parameters.get("records")
        if isinstance(records, list) and records and isinstance(records[0], dict):
            names = []
            for record in records:
                if isinstance(record, dict):
                    names.extend(record.keys())
            return names
        return []

    def _policy_version(self, model_name):
        if not model_name:
            return False
        conf = self.env["terpo.ai.confidential.policy.engine"].get_model_policy(model_name)
        return conf.get("write_date") or False

    def _audit_blocked(
        self,
        error,
        tool=None,
        model_name=None,
        operation=None,
        source=None,
        thread=None,
        duration_ms=0,
        parameters=None,
        event_type="tool_call",
    ):
        self.env["terpo.ai.confidential.audit.service"].log(
            "blocked",
            model_name=model_name,
            operation=operation,
            tool=tool,
            thread=thread,
            reason_code=getattr(error, "reason_code", None) or REASON_CODES["sanitization_failed"],
            field_names=self._field_names(parameters or {}),
            source=source or "execute",
            duration_ms=duration_ms,
            policy_version=self._policy_version(model_name),
            event_type=event_type,
        )
