import json
from unittest.mock import patch

from odoo.exceptions import UserError
from odoo.tests import TransactionCase, tagged


@tagged("post_install", "-at_install")
class TestApprovedHardening(TransactionCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.gateway = cls.env["terpo.ai.confidentiality.gateway"]
        cls.sanitizer = cls.env["terpo.ai.confidential.data.sanitizer"]
        cls.masking = cls.env["terpo.ai.confidential.masking.engine"]
        cls.engine = cls.env["terpo.ai.confidential.policy.engine"]
        cls.validator = cls.env["terpo.ai.confidential.access.validator"]
        cls.partner_model = cls.env["ir.model"].search([("model", "=", "res.partner")], limit=1)
        cls.category_model = cls.env["ir.model"].search(
            [("model", "=", "res.partner.category")], limit=1
        )
        cls.email_field = cls.env["ir.model.fields"].search(
            [("model_id", "=", cls.partner_model.id), ("name", "=", "email")], limit=1
        )
        cls.name_field = cls.env["ir.model.fields"].search(
            [("model_id", "=", cls.partner_model.id), ("name", "=", "name")], limit=1
        )
        cls.parent_field = cls.env["ir.model.fields"].search(
            [("model_id", "=", cls.partner_model.id), ("name", "=", "parent_id")], limit=1
        )
        cls.config = cls.env["terpo.ai.confidential"].create({"model_id": cls.partner_model.id})
        cls.partner = cls.env["res.partner"].create(
            {"name": "Hardening Partner", "email": "hardening@example.com"}
        )
        cls.retriever = cls.env.ref("terpo_ai_tool.terpo_ai_tool_odoo_record_retriever")
        cls.creator = cls.env.ref("terpo_ai_tool.terpo_ai_tool_odoo_record_creator")
        cls.executor = cls.env.ref(
            "terpo_ai_tool.terpo_ai_tool_odoo_model_method_executor"
        )

    def setUp(self):
        super().setUp()
        self.engine.invalidate_cache()
        self.config.write(
            {
                "default_policy": "inherit",
                "read_policy": "allow",
                "create_policy": "allow",
                "write_policy": "allow",
                "unlink_policy": "allow",
                "strict_relations": False,
                "preserve_record_ids": True,
                "allow_inspection": True,
                "allow_method_execution": False,
            }
        )
        self.config.field_ids.unlink()

    def _flag(self, field, **vals):
        return self.env["terpo.ai.confidential.field"].create(
            {"config_id": self.config.id, "field_id": field.id, **vals}
        )


    def test_config_methods_extend_tool_allowlist(self):
        self.config.write({"allow_method_execution": False})
        self.engine.invalidate_cache()
        with self.assertRaises(UserError):
            self.validator.validate_method_execution("res.partner", "copy")
        self.env["terpo.ai.confidential.method"].create(
            {"config_id": self.config.id, "name": "copy"}
        )
        self.config.write({"allow_method_execution": True})
        self.engine.invalidate_cache()
        self.validator.validate_method_execution("res.partner", "copy")
        self.assertEqual(
            self.executor.get_allowed_methods_for_execution("res.partner") & {"copy"},
            {"copy"},
        )

    def test_tool_allow_all_methods_and_method_lines(self):
        self.executor.write({"confidential_allow_all_methods": True})
        self.engine.invalidate_cache()
        self.assertIn("copy", self.executor.get_allowed_methods_for_execution("res.partner"))
        self.executor.write({"confidential_allow_all_methods": False})
        self.env["terpo.ai.confidential.method"].create(
            {
                "tool_id": self.executor.id,
                "model_id": self.partner_model.id,
                "name": "copy",
            }
        )
        self.engine.invalidate_cache()
        self.assertIn("copy", self.executor.get_allowed_methods_for_execution("res.partner"))
        self.assertNotIn("copy", self.executor.get_allowed_methods_for_execution("res.users"))


    def test_allow_private_methods_flag(self):
        private_name = sorted(
            name
            for name in dir(type(self.env["res.partner"]))
            if name.startswith("_")
            and not name.startswith("__")
            and callable(getattr(type(self.env["res.partner"]), name, None))
        )[0]
        self.config.write({"allow_method_execution": True})
        self.executor.write(
            {"confidential_allow_all_methods": True, "confidential_allow_private_methods": False}
        )
        self.engine.invalidate_cache()
        with self.assertRaises(UserError):
            self.validator.validate_method_execution(
                "res.partner", private_name, tool=self.executor
            )
        self.assertNotIn(
            private_name, self.executor.get_allowed_methods_for_execution("res.partner")
        )
        self.executor.write({"confidential_allow_private_methods": True})
        self.engine.invalidate_cache()
        self.assertIn(
            private_name, self.executor.get_allowed_methods_for_execution("res.partner")
        )
        self.validator.validate_method_execution(
            "res.partner", private_name, tool=self.executor
        )
        self.env["terpo.ai.confidential.method"].create(
            {"config_id": self.config.id, "name": "_config_private_method"}
        )
        self.executor.write({"confidential_allow_all_methods": False})
        self.engine.invalidate_cache()
        self.validator.validate_method_execution(
            "res.partner", "_config_private_method", tool=self.executor
        )


    def test_prompt_unknown_keys_are_masked(self):
        self._flag(self.email_field, read_policy="mask", profile="email_domain")
        values = self.gateway.sanitize_prompt_values(
            {
                "email": "hardening@example.com",
                "customer_email": "hardening@example.com",
                "thread_id": 42,
                "is_test": True,
            },
            model_name="res.partner",
        )
        self.assertNotEqual(values["customer_email"], "hardening@example.com")
        self.assertEqual(values["email"], "h***@example.com")
        self.assertEqual(values["thread_id"], 42)
        self.assertTrue(values["is_test"])

    def test_provider_messages_resanitize_tool_result(self):
        self._flag(self.email_field, read_policy="mask", profile="email_domain")
        messages = self.gateway.sanitize_provider_messages(
            [
                {"role": "user", "content": "Show my email"},
                {
                    "role": "tool",
                    "tool_call_id": "call_1",
                    "content": json.dumps([{"email": "hardening@example.com"}]),
                },
            ],
            model_name="res.partner",
        )
        self.assertEqual(messages[0]["content"], "Show my email")
        self.assertNotIn("hardening@example.com", messages[1]["content"])
        self.assertIn("h***@example.com", messages[1]["content"])

    def test_provider_texts_and_payload_mask_freeform(self):
        self.config.write({"read_policy": "mask"})
        self.engine.invalidate_cache()
        texts = self.gateway.sanitize_provider_texts(
            ["secret text"], model_name="res.partner"
        )
        self.assertNotEqual(texts[0], "secret text")
        generic = self.gateway.sanitize_provider_texts(["secret text"])
        self.assertEqual(generic[0], "secret text")

    def test_usage_point_context_hook_sanitizes_unknown_keys(self):
        self._flag(self.email_field, read_policy="mask", profile="email_domain")
        context = self.env["terpo.ai.usage.point"]._prepare_prompt_context(
            {"related_model": "res.partner", "customer_email": "hardening@example.com"}
        )
        self.assertNotEqual(context["customer_email"], "hardening@example.com")
        self.assertEqual(context["related_model"], "res.partner")

    def test_request_normalize_messages_resanitizes_tool_message(self):
        self._flag(self.email_field, read_policy="mask", profile="email_domain")
        messages = self.env["terpo.ai.request"]._normalize_messages(
            [
                {
                    "role": "tool",
                    "content": json.dumps({"email": "hardening@example.com"}),
                }
            ],
            model_name="res.partner",
        )
        self.assertNotIn("hardening@example.com", messages[0]["content"])

    def test_sanitizer_empty_fields_and_generic_scalars(self):
        self._flag(self.email_field, read_policy="mask", profile="email_domain")
        self.assertEqual(
            self.sanitizer.sanitize(
                {"name": "Hardening Partner", "email": "hardening@example.com"},
                model_name="res.partner",
                fields=[],
            ),
            {},
        )
        generic = self.sanitizer.sanitize(
            {"secret": "abcd", "number": 123}, model_name=None, strict=False
        )
        self.assertNotEqual(generic["secret"], "abcd")
        self.assertNotEqual(generic["number"], 123)

    def test_sanitizer_model_mask_applies_to_scalar_and_list_ids(self):
        self.config.write({"read_policy": "mask", "preserve_record_ids": False})
        self.engine.invalidate_cache()
        masked = self.sanitizer.sanitize("hardening@example.com", model_name="res.partner")
        self.assertNotEqual(masked, "hardening@example.com")
        ids = self.sanitizer.sanitize([self.partner.id], model_name="res.partner")
        self.assertNotEqual(ids[0], self.partner.id)
        self.config.write({"read_policy": "allow", "preserve_record_ids": False})
        self.engine.invalidate_cache()
        ids = self.sanitizer.sanitize([self.partner.id], model_name="res.partner")
        self.assertNotEqual(ids[0], self.partner.id)

    def test_gateway_sanitizer_error_rolls_back_create(self):
        name = "Rollback Created Partner"
        error = __import__(
            "odoo.addons.terpo_ai_confidential.models.common",
            fromlist=["TerpoAiConfidentialityError"],
        ).TerpoAiConfidentialityError("boom", reason_code="sanitization_failed")
        with patch.object(
            type(self.gateway), "_sanitize_tool_result", side_effect=error
        ):
            with self.assertRaises(UserError):
                self.gateway.execute_tool(
                    self.creator,
                    {"model": "res.partner", "fields": {"name": name}},
                    channel="test",
                )
        self.assertFalse(self.env["res.partner"].search([("name", "=", name)]))

    def test_cache_model_move_invalidation_and_immutable_copy(self):
        self.config.unlink()
        self.engine.invalidate_cache()
        category_config = self.env["terpo.ai.confidential"].create(
            {"model_id": self.category_model.id, "read_policy": "block"}
        )
        self.engine.invalidate_cache()
        self.assertFalse(self.engine.get_model_policy("res.partner")["has_config"])
        self.assertTrue(self.engine.get_model_policy("res.partner.category")["has_config"])
        category_config.write({"model_id": self.partner_model.id})
        self.assertTrue(self.engine.get_model_policy("res.partner")["has_config"])
        self.assertFalse(self.engine.get_model_policy("res.partner.category")["has_config"])
        policy = self.engine.get_model_policy("res.partner")
        policy["has_config"] = False
        self.assertTrue(self.engine.get_model_policy("res.partner")["has_config"])

    def test_search_allow_cannot_override_masked_read(self):
        self.config.write({"read_policy": "mask"})
        self._flag(
            self.email_field,
            read_policy="mask",
            search_policy="allow",
            profile="email_domain",
        )
        self.engine.invalidate_cache()
        policy = self.engine.resolve_policy("res.partner", "email", "search")
        self.assertEqual(policy["decision"], "block")

    def test_inspection_and_method_flags_are_independent_of_read_block(self):
        self.config.write(
            {"read_policy": "block", "allow_inspection": True, "allow_method_execution": True}
        )
        self.engine.invalidate_cache()
        self.validator.validate_inspection("res.partner")
        self.validator.validate_method_execution("res.partner", "search_count")
        self.config.write({"allow_inspection": False, "allow_method_execution": False})
        self.engine.invalidate_cache()
        with self.assertRaises(UserError):
            self.validator.validate_inspection("res.partner")
        with self.assertRaises(UserError):
            self.validator.validate_method_execution("res.partner", "search_count")

    def test_proxy_parity_and_tool_contract(self):
        self._flag(self.email_field, read_policy="allow")
        self._flag(
            self.parent_field,
            read_policy="mask",
            relation_policy="mask",
            profile="name_initial",
        )
        parent = self.env["res.partner"].create({"name": "Parent Secret"})
        child = self.env["res.partner"].create({"name": "Child", "parent_id": parent.id})
        proxy = self.env["terpo.ai.thread"]._get_related_record_proxy(child)
        self.assertEqual(proxy.get_field("parent_id"), "P*** S***")
        self.retriever.write(
            {
                "confidential_allow_all_models": False,
                "confidential_allowed_model_ids": [(6, 0, [self.partner_model.id])],
                "confidential_allowed_field_ids": [(6, 0, [self.name_field.id])],
            }
        )
        self.engine.invalidate_cache()
        restricted_proxy = self.env["terpo.ai.thread"]._get_related_record_proxy(
            child, tool=self.retriever
        )
        self.assertNotEqual(restricted_proxy.get_field("email"), "hardening@example.com")

    def test_pseudonym_shared_across_with_context(self):
        self.config.write({"preserve_record_ids": False})
        self.engine.invalidate_cache()
        first = self.sanitizer.sanitize_rows(
            "res.partner", [{"id": self.partner.id, "name": "x"}]
        )[0]["id"]
        second = self.sanitizer.with_context(extra="ctx").sanitize_rows(
            "res.partner", [{"id": self.partner.id, "name": "x"}]
        )[0]["id"]
        self.assertEqual(first, second)

    def test_masking_edge_cases(self):
        self.assertEqual(self.masking.mask_string("0", "number_range"), "0")
        self.assertEqual(self.masking.mask_string("0.5", "number_range"), "0.1-1")
        self.assertEqual(self.masking.mask_string("inf", "number_range"), "***")
        self.assertEqual(self.masking.mask_string("1234", "phone_last4"), "****")
        self.assertEqual(
            self.masking.mask_string("abc", "custom_regex", "^z", "***"), "***"
        )

    def test_retention_non_positive_disables_stage(self):
        service = self.env["terpo.ai.confidential.audit.service"]
        old_audit = self.env["terpo.ai.confidential.audit"].sudo().create(
            {
                "user_id": self.env.user.id,
                "decision": "allowed",
                "event_type": "tool_call",
            }
        )
        self.env.cr.execute(
            "UPDATE terpo_ai_confidential_audit SET create_date = now() - interval '500 days' WHERE id = %s",
            (old_audit.id,),
        )
        icp = self.env["ir.config_parameter"].sudo()
        icp.set_param("terpo_ai_confidential.audit_archive_days", "-1")
        icp.set_param("terpo_ai_confidential.audit_retention_days", "0")
        result = service.archive_and_purge()
        self.assertEqual(result, {"archived": 0, "purged": 0})
        old_audit.invalidate_recordset()
        self.assertTrue(old_audit.exists())
        self.assertFalse(old_audit.archived)

    def test_prompt_test_with_related_model_but_no_record(self):
        self._flag(self.name_field, read_policy="mask", profile="generic")
        self.config.write({"preserve_record_ids": False})
        self.engine.invalidate_cache()
        prompt = self.env["terpo.ai.prompt"].create(
            {
                "name": "No Record Prompt",
                "template": "{{ related_display_name }}",
                "format": "text",
                "arguments_json": "{}",
            }
        )
        wizard = self.env["terpo.ai.prompt.test"].create({"prompt_id": prompt.id})
        result = wizard.test_prompt_with_context(
            {
                "related_model": "res.partner",
                "related_display_name": "Hardening Partner",
                "related_res_id": self.partner.id,
            }
        )
        self.assertTrue(result["success"])
        self.assertNotIn("Hardening Partner", result["rendered_template"])
        self.assertNotEqual(result["context_used"]["related_res_id"], self.partner.id)
