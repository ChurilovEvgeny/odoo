from types import SimpleNamespace

from odoo.exceptions import UserError
from odoo.tests import TransactionCase, tagged

from ..models.common import MAX_DEPTH, MAX_ITEMS, MAX_STRING_LENGTH


@tagged("post_install", "-at_install")
class TestDataSanitizer(TransactionCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.sanitizer = cls.env["terpo.ai.confidential.data.sanitizer"]
        cls.masking = cls.env["terpo.ai.confidential.masking.engine"]
        cls.partner_model = cls.env["ir.model"].search([("model", "=", "res.partner")], limit=1)
        cls.email_field = cls.env["ir.model.fields"].search(
            [("model_id", "=", cls.partner_model.id), ("name", "=", "email")], limit=1
        )
        cls.name_field = cls.env["ir.model.fields"].search(
            [("model_id", "=", cls.partner_model.id), ("name", "=", "name")], limit=1
        )
        cls.config = cls.env["terpo.ai.confidential"].create({"model_id": cls.partner_model.id})
        cls.partner = cls.env["res.partner"].create(
            {"name": "John Doe", "email": "john@example.com", "phone": "+7 999 123-45-67"}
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
                "strict_relations": False,
                "preserve_record_ids": True,
            }
        )
        self.config.field_ids.unlink()

    def _flag(self, field, **vals):
        line = self.config.field_ids.filtered(lambda item: item.field_id == field)
        if line:
            line.write(vals)
            return line
        return self.env["terpo.ai.confidential.field"].create(
            {"config_id": self.config.id, "field_id": field.id, **vals}
        )

    def test_sanitize_rows_masks_and_omits(self):
        self._flag(self.email_field, read_policy="mask", profile="email_full")
        self._flag(self.name_field, read_policy="block")
        rows = self.sanitizer.sanitize_rows(
            "res.partner",
            [{"id": self.partner.id, "name": "John Doe", "email": "john@example.com"}],
        )
        self.assertEqual(len(rows), 1)
        self.assertNotIn("name", rows[0])
        self.assertEqual(rows[0]["email"], self.masking.mask_string("john@example.com", "email_full"))

    def test_all_field_types_masking(self):
        cases = [
            ("char", "abc"),
            ("text", "abcdef"),
            ("html", "<p>Secret</p>"),
            ("email", "john@example.com"),
            ("phone", "+7 999 123-45-67"),
            ("integer", 42),
            ("float", 3.14),
            ("monetary", 10.0),
            ("date", "2026-01-02"),
            ("datetime", "2026-01-02 10:00:00"),
            ("boolean", True),
            ("selection", "draft"),
            ("binary", b"raw-bytes"),
            ("one2many", [1, 2]),
            ("many2many", [1, 2]),
        ]
        for field_type, value in cases:
            field = SimpleNamespace(type=field_type, relational=field_type in ("one2many", "many2many"))
            masked = self.masking.mask_value(field, value, "generic")
            self.assertIsNotNone(masked)
            if field_type == "binary":
                self.assertEqual(masked, "[binary omitted]")
        m2o_field = SimpleNamespace(type="many2one", relational=True)
        self.assertEqual(
            self.masking.mask_value(m2o_field, (1, "Visible Name"), "generic"),
            (1, self.masking.mask_string("Visible Name", "generic")),
        )

    def test_display_name_uses_display_name_policy(self):
        self._flag(self.name_field, read_policy="mask", profile="generic")
        value = self.sanitizer.sanitize_display_name("res.partner", "John Doe")
        self.assertEqual(value, "J******e")
        self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
        self._flag(self.name_field, read_policy="block")
        self.assertEqual(
            self.sanitizer.sanitize_display_name("res.partner", "John Doe"),
            "[restricted]",
        )

    def test_relation_modes(self):
        parent = self.env["res.partner"].create({"name": "Parent Secret"})
        child = self.env["res.partner"].create({"name": "Child", "parent_id": parent.id})
        self._flag(self.name_field, read_policy="mask")
        preserved = self.sanitizer.sanitize_rows(
            "res.partner",
            [{"id": child.id, "parent_id": [parent.id, "Parent Secret"]}],
        )[0]["parent_id"]
        self.assertEqual(preserved[0], parent.id)
        self.assertEqual(preserved[1], "P***********t")
        self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
        self.config.write({"strict_relations": True})
        omitted = self.sanitizer.sanitize_rows(
            "res.partner",
            [{"id": child.id, "parent_id": [parent.id, "Parent Secret"]}],
        )[0]["parent_id"]
        self.assertIsNone(omitted)

    def test_unknown_model_hint_is_not_trusted(self):
        with self.assertRaises(UserError):
            self.sanitizer.sanitize(
                {"email": "john@example.com", "_model": "res.partner"},
                model_name=None,
            )
        self._flag(self.email_field, read_policy="mask", profile="email_full")
        result = self.sanitizer.sanitize(
            {"email": "john@example.com", "_model": "res.users", "model": "res.users"},
            model_name="res.partner",
        )
        self.assertEqual(result["email"], self.masking.mask_string("john@example.com", "email_full"))
        self.assertNotEqual(result.get("_model"), "res.users")

    def test_unknown_structure_is_omitted_in_strict_mode(self):
        self.config.write({"strict_relations": True})
        result = self.sanitizer.sanitize(
            {"name": "John Doe", "unknown": {"secret": "value"}},
            model_name="res.partner",
        )
        self.assertNotIn("unknown", result)

    def test_limits_fail_closed(self):
        deep = {"name": "x"}
        for _ in range(MAX_DEPTH + 2):
            deep = {"child_ids": [deep]}
        with self.assertRaises(UserError):
            self.sanitizer.sanitize(deep, model_name="res.partner")
        with self.assertRaises(UserError):
            self.sanitizer.sanitize({"name": "x" * (MAX_STRING_LENGTH + 1)}, model_name="res.partner")
        with self.assertRaises(UserError):
            self.sanitizer.sanitize({"unknown": [1] * (MAX_ITEMS + 1)}, model_name="res.partner", strict=False)

    def test_invalid_and_unsafe_regex_is_rejected(self):
        with self.assertRaises(UserError):
            self.masking.mask_string("abc", "custom_regex", "(a+)+$", "***")
        with self.assertRaises(UserError):
            self.masking.mask_string("abc", "custom_regex", "[", "***")

    def test_preserve_record_ids_pseudonymizes_per_request(self):
        self.config.write({"preserve_record_ids": False})
        first = self.sanitizer.sanitize_rows(
            "res.partner", [{"id": self.partner.id, "name": "John Doe"}]
        )
        second = self.sanitizer.sanitize_rows(
            "res.partner", [{"id": self.partner.id, "name": "John Doe"}]
        )
        self.assertNotEqual(first[0]["id"], self.partner.id)
        self.assertEqual(first[0]["id"], second[0]["id"])
        self.assertIsInstance(first[0]["id"], str)

    def test_binary_is_always_omitted(self):
        result = self.sanitizer.sanitize(
            {"id": self.partner.id, "image_1920": b"secret-binary"},
            model_name="res.partner",
        )
        self.assertEqual(result["image_1920"], "[binary omitted]")

    def test_nested_payload_known_fields(self):
        self._flag(self.email_field, read_policy="mask", profile="email_full")
        result = self.sanitizer.sanitize(
            {"name": "John Doe", "email": "john@example.com", "nested": {"email": "john@example.com"}},
            model_name="res.partner",
        )
        self.assertEqual(result["email"], self.masking.mask_string("john@example.com", "email_full"))
        self.assertEqual(
            result["nested"]["email"],
            self.masking.mask_string("john@example.com", "email_full"),
        )
