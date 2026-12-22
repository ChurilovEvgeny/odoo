import json
from unittest.mock import patch

from odoo.exceptions import UserError
from odoo.tests import TransactionCase, tagged


@tagged("post_install", "-at_install")
class TestToolIntegration(TransactionCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.partner_model = cls.env["ir.model"].search([("model", "=", "res.partner")], limit=1)
        cls.email_field = cls.env["ir.model.fields"].search(
            [("model_id", "=", cls.partner_model.id), ("name", "=", "email")], limit=1
        )
        cls.config = cls.env["terpo.ai.confidential"].create({"model_id": cls.partner_model.id})
        cls.partner = cls.env["res.partner"].create(
            {"name": "Integration Partner", "email": "integration@example.com"}
        )
        cls.retriever = cls.env.ref("terpo_ai_tool.terpo_ai_tool_odoo_record_retriever")
        cls.provider = cls.env["terpo.ai.provider"].search([], limit=1)
        cls.chat_model = cls.env["terpo.ai.model"].search(
            [("provider_id", "=", cls.provider.id)], limit=1
        )

    def setUp(self):
        super().setUp()
        self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
        self.config.write(
            {
                "read_policy": "allow",
                "write_policy": "allow",
                "create_policy": "allow",
                "unlink_policy": "allow",
            }
        )
        self.config.field_ids.unlink()

    def test_custom_function_tool_without_contract_is_blocked(self):
        tool = self.env["terpo.ai.tool"].create(
            {
                "name": "integration_unconfigured_tool",
                "description": "probe",
                "implementation": "function",
                "function_operation": "read",
            }
        )
        with self.assertRaises(UserError):
            tool.execute({"value": 1}, execution_context={"source": "internal"})

    def test_tool_contract_model_restriction_blocks_before_execution(self):
        users_model = self.env["ir.model"].search([("model", "=", "res.users")], limit=1)
        self.retriever.write(
            {
                "confidential_allow_all_models": False,
                "confidential_allowed_model_ids": [(6, 0, users_model.ids)],
            }
        )
        with self.assertRaises(UserError):
            self.retriever.execute(
                {"model": "res.partner", "domain": [], "fields": ["name"]}
            )

    def test_trusted_contract_does_not_require_admin_approval(self):
        tool = self.env["terpo.ai.tool"].create(
            {
                "name": "integration_trusted_tool",
                "description": "probe",
                "implementation": "function",
                "function_operation": "read",
            }
        )
        tool.write(
            {
                "confidential_mode": "trusted",
                "confidential_allowed_operations": "read",
                "confidential_allow_all_models": True,
            }
        )
        self.retriever.env["terpo.ai.confidential.access.validator"].validate_tool_call(
            tool, {}
        )

    def test_trusted_tool_execution_has_no_sudo(self):
        user = self.env["res.users"].create(
            {
                "name": "Confidential Tool User",
                "login": "confidential_tool_user",
                "groups_id": [(6, 0, [self.env.ref("base.group_user").id])],
            }
        )
        thread = self.env["terpo.ai.thread"].create(
            {
                "name": "Tool Sudo Test Thread",
                "user_id": user.id,
                "provider_id": self.provider.id,
                "model_id": self.chat_model.id,
                "tool_ids": [(6, 0, self.retriever.ids)],
            }
        )
        seen = []

        def fake_retriever(self, model, domain=None, fields=None, limit=100):
            seen.append({"su": self.env.su, "uid": self.env.uid})
            return []

        with patch.object(
            type(self.retriever), "odoo_record_retriever_execute", new=fake_retriever
        ):
            result = self.retriever.with_user(user).execute(
                {"model": "res.partner", "domain": [], "fields": ["name"]},
                execution_context={"source": "thread", "thread": thread},
            )
        self.assertEqual(result, [])
        self.assertEqual(len(seen), 1)
        self.assertFalse(seen[0]["su"])
        self.assertEqual(seen[0]["uid"], user.id)
        audit = self.env["terpo.ai.confidential.audit"].search(
            [("user_id", "=", user.id), ("tool_id", "=", self.retriever.id)], limit=1
        )
        self.assertTrue(audit)

    def test_method_executor_allowlist_via_gateway(self):
        executor = self.env.ref("terpo_ai_tool.terpo_ai_tool_odoo_model_method_executor")
        with self.assertRaises(UserError):
            executor.execute(
                {"model": "res.partner", "method": "unlink", "args": []}
            )
        self.config.write({"allow_method_execution": True})
        self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
        result = executor.execute(
            {"model": "res.partner", "method": "search_count", "args": ["[]"]}
        )
        self.assertGreaterEqual(result.get("result", 0), 0)

    def test_mail_message_llm_history_never_falls_back_to_display_result(self):
        thread = self.env["terpo.ai.thread"].create(
            {
                "name": "History Thread",
                "provider_id": self.provider.id,
                "model_id": self.chat_model.id,
            }
        )
        assistant_message = thread.message_post(
            body="calling tool",
            terpo_ai_role="assistant",
            terpo_ai_body_json={
                "tool_calls": [
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "odoo_record_retriever", "arguments": "{}"},
                    }
                ]
            },
        )
        old_message = thread.message_post(
            body="\u200b",
            terpo_ai_role="tool",
            terpo_ai_body_json={
                "tool_call_id": "call_1",
                "status": "completed",
                "result": [{"email": "integration@example.com"}],
                "assistant_message_id": assistant_message.id,
            },
        )
        sanitized_message = thread.message_post(
            body="\u200b",
            terpo_ai_role="tool",
            terpo_ai_body_json={
                "tool_call_id": "call_1",
                "status": "completed",
                "result": [{"email": "integration@example.com"}],
            },
        )
        sanitized_message.write(
            {
                "terpo_ai_llm_body_json": {
                    "result": [{"email": "i***@example.com"}],
                    "llm_redacted": True,
                    "security_status": "masked",
                }
            }
        )
        provider_messages = thread._build_provider_messages(
            [assistant_message, old_message, sanitized_message]
        )
        tool_messages = [item for item in provider_messages if item.get("role") == "tool"]
        self.assertEqual(len(tool_messages), 1)
        self.assertNotIn("integration@example.com", tool_messages[0]["content"])
        self.assertIn("unavailable", tool_messages[0]["content"])

        # The explicitly sanitized message is the one actually used when the
        # old message is absent.
        provider_messages = thread._build_provider_messages(
            [assistant_message, sanitized_message]
        )
        tool_messages = [item for item in provider_messages if item.get("role") == "tool"]
        self.assertIn("i***@example.com", tool_messages[0]["content"])

    def test_blocked_chat_tool_call_audits_after_savepoint_and_stores_no_raw_result(self):
        thread = self.env["terpo.ai.thread"].create(
            {
                "name": "Blocked Tool Thread",
                "provider_id": self.provider.id,
                "model_id": self.chat_model.id,
                "tool_ids": [(6, 0, self.retriever.ids)],
            }
        )
        assistant_message = thread.message_post(
            body="", terpo_ai_role="assistant", author_id=False
        )
        tool_call = {
            "id": "call_blocked",
            "type": "function",
            "function": {
                "name": "odoo_record_retriever",
                "arguments": json.dumps(
                    {
                        "model": "res.partner",
                        "domain": [["id", "=", self.partner.id]],
                        "fields": ["email"],
                    }
                ),
            },
        }
        tool_message = assistant_message.post_tool_call(
            tool_call, thread_model=thread, assistant_message=assistant_message
        )
        self.config.write({"read_policy": "block"})
        events = list(tool_message.execute_tool_call(thread_model=thread))
        self.assertTrue(any(event.get("type") == "tool_failed" for event in events))
        tool_message.invalidate_recordset()
        self.assertFalse(tool_message.terpo_ai_llm_body_json)
        data = tool_message.terpo_ai_body_json or {}
        self.assertEqual(data.get("status"), "error")
        self.assertNotIn("result", data)
        audit = self.env["terpo.ai.confidential.audit"].search(
            [
                ("tool_id", "=", self.retriever.id),
                ("decision", "=", "blocked"),
                ("model_name", "=", "res.partner"),
                ("reason_code", "=", "operation_blocked"),
            ],
            limit=1,
        )
        self.assertTrue(audit)

    def test_allowed_fields_dropdown_restricts_fields(self):
        name_field = self.env["ir.model.fields"].search(
            [("model_id", "=", self.partner_model.id), ("name", "=", "name")], limit=1
        )
        self.retriever.write({"confidential_allowed_field_ids": [(6, 0, name_field.ids)]})
        with self.assertRaises(UserError):
            self.retriever.execute(
                {
                    "model": "res.partner",
                    "domain": [("id", "=", self.partner.id)],
                    "fields": ["email"],
                }
            )
        rows = self.retriever.execute(
            {
                "model": "res.partner",
                "domain": [("id", "=", self.partner.id)],
                "fields": ["name"],
            }
        )
        self.assertEqual(rows[0]["name"], "Integration Partner")

    def test_method_options_rpc_returns_dropdown_choices(self):
        options = self.env["terpo.ai.tool"].get_confidential_method_options(
            [self.partner_model.id], False
        )
        self.assertIn("search_count", options)
        self.assertIn("read", options)
        self.assertTrue(all(not option.startswith("_") for option in options))

    def test_execute_for_chat_returns_gateway_status(self):
        self.env["terpo.ai.confidential.field"].create(
            {
                "config_id": self.config.id,
                "field_id": self.email_field.id,
                "read_policy": "mask",
                "profile": "email_domain",
            }
        )
        response = self.retriever.execute_for_chat(
            {
                "model": "res.partner",
                "domain": [("id", "=", self.partner.id)],
                "fields": ["email"],
            }
        )
        self.assertEqual(response["display_result"][0]["email"], "i***@example.com")
        self.assertEqual(response["llm_result"][0]["email"], "i***@example.com")
        self.assertEqual(response["security_status"], "masked")
