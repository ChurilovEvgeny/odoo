from odoo import _, api, fields, models
from odoo.exceptions import ValidationError

from .common import (
    MODEL_MASK_PROFILES,
    POLICY_SELECTION,
    validate_custom_regex,
)


class TerpoAiConfidential(models.Model):
    _name = "terpo.ai.confidential"
    _description = "LLM Confidentiality Configuration"
    _rec_name = "name"
    _order = "model_id"
    _rec_names_search = ["model_id.name", "model_id.model"]

    name = fields.Char(
        string="Configuration",
        compute="_compute_name",
        readonly=True,
        help="Read-only display name generated from the selected Odoo model. "
        "It is used in lists, search and audit records; it is not a user-editable policy setting.",
    )
    model_id = fields.Many2one(
        "ir.model",
        string="Model",
        required=True,
        ondelete="cascade",
        index=True,
        help="Odoo model whose business data is shared with AI chats, tools and MCP. "
        "Only one confidentiality configuration can be created per model (database uniqueness constraint). "
        "Deleting the configuration restores the behavior of an unconfigured model: access is then governed by the global default model policy. "
        "If field-level policies already exist, the model cannot be changed until those field lines are removed.",
    )
    profile = fields.Selection(
        MODEL_MASK_PROFILES,
        string="Masking Profile",
        default="generic",
        required=True,
        help="Model-level default masking profile. It is used for model-level masked decisions, masked scalar values "
        "and as the fallback profile for field policies that inherit the model profile. A field-level profile overrides this value. "
        "Profiles include generic masking, email/domain, phone last digits, name initials, number hiding/range, date year, "
        "binary omission and custom regular expression. Masking never grants access by itself: it only transforms values after a mask decision.",
    )
    regex = fields.Char(
        string="Masking Regex",
        help="Regular expression used only when the masking profile is 'Custom Regular Expression'. "
        "Required for that profile, validated on save, length-limited and checked for common ReDoS constructs; "
        "a runtime timeout is also applied where the regex engine supports it. The expression is ignored by all other profiles.",
    )
    replacement = fields.Char(
        string="Masking Replacement",
        default="***",
        help="Replacement string used by the custom regular expression. The default '***' is used when the field is empty. "
        "It is ignored for non-custom masking profiles. Python regular-expression backreferences are supported by the regex engine.",
    )
    # New centralized policy fields.
    default_policy = fields.Selection(
        POLICY_SELECTION,
        string="Default Policy",
        default="inherit",
        required=True,
        help="Fallback policy for operations that inherit their setting. Resolution order is: explicit operation policy, "
        "then this Default Policy, then the global default model policy. Allow: permit the operation subject to standard Odoo ACLs and record rules. "
        "Mask: permit and mask values before sending them to the LLM (not valid for Create/Write/Unlink). Block: deny the operation. "
        "Inherit: use the global default model policy. A model-level Block always wins over field-level Allow. "
        "If this is Mask, Create/Write/Unlink must be explicitly set to Allow or Block.",
    )
    read_policy = fields.Selection(
        POLICY_SELECTION,
        string="Read Policy",
        default="inherit",
        required=True,
        help="Policy for reading model data through AI tools, prompt context and related record proxy. "
        "It also acts as the default for Search, Group By, Sort, Aggregate, Inspection, Method Execution result handling and Relation operations unless those have their own field policy. "
        "Inherit uses the model default policy. Block always wins over field Allow. "
        "Binary and reference values remain omitted/restricted for safety even when reading is allowed.",
    )
    create_policy = fields.Selection(
        POLICY_SELECTION,
        string="Create Policy",
        default="inherit",
        required=True,
        help="Policy for creating records through AI tools. Mask is not allowed for write operations and is rejected by validation. "
        "Inherit uses the model default policy; if the default is Mask, Create must be explicitly set to Allow or Block. "
        "Field-level write policies can further restrict or allow individual fields, but a model Block always wins.",
    )
    write_policy = fields.Selection(
        POLICY_SELECTION,
        string="Write Policy",
        default="inherit",
        required=True,
        help="Policy for updating records through AI tools. Mask is not allowed for write operations and is rejected by validation. "
        "Inherit uses the model default policy; if the default is Mask, Write must be explicitly set to Allow or Block. "
        "Nested x2many commands and relational values are validated against the related model policies before execution.",
    )
    unlink_policy = fields.Selection(
        POLICY_SELECTION,
        string="Unlink Policy",
        default="inherit",
        required=True,
        help="Policy for deleting records through AI tools. Mask is not allowed for write operations and is rejected by validation. "
        "Inherit uses the model default policy; if the default is Mask, Unlink must be explicitly set to Allow or Block. "
        "The selection domain is validated before deletion and standard Odoo record rules still apply.",
    )
    allow_inspection = fields.Boolean(
        string="Allow Inspection",
        default=True,
        help="Allow the AI model inspector tool to inspect metadata (field descriptions and schema) of this model. "
        "This switch is independent from Read Policy: even with Read Policy = Block, metadata inspection can be allowed when this flag is enabled. "
        "Field names/types whose field policy resolves to Block or Mask are still hidden from the inspector output. "
        "When disabled, the model inspector is blocked for this model.",
    )
    allow_method_execution = fields.Boolean(
        string="Allow Method Execution",
        default=False,
        help="Allow the Model Method Executor tool to call methods on this model. When disabled, all method execution is blocked before validation. "
        "When enabled, allowed methods are the union of: the baseline safe read-method allowlist, methods configured on the tool contract, "
        "and methods listed in this configuration's Additional Allowed Methods page. Private methods additionally require Allow Private Methods on the tool. "
        "Method arguments are validated and the result is passed through the confidentiality sanitizer; model/field policies still apply.",
    )
    strict_relations = fields.Boolean(
        string="Strict Relations",
        default=False,
        help="When enabled, related records whose field Relation Policy is Inherit are omitted from LLM payloads, and unknown nested payload branches are dropped. "
        "A field-level Relation Policy Preserve or Mask explicitly overrides this default for that field. "
        "When disabled, Inherit relations use Preserve and are sanitized by the related model/field policies. "
        "Strict Relations affects payload sanitization; it does not replace write validation or Odoo ACLs.",
    )
    preserve_record_ids = fields.Boolean(
        string="Preserve Record IDs",
        default=True,
        help="When enabled, real database record IDs may be sent to the LLM (subject to field and relation policies). "
        "Disable to replace IDs, relation IDs and method search result IDs with pseudonyms that are stable within one AI request/transaction "
        "but change between requests, preventing cross-request correlation. Display names and other field values are still governed by their own masking profiles.",
    )
    allow_group_ids = fields.Many2many(
        "res.groups",
        "terpo_ai_confidential_group_rel",
        "config_id",
        "group_id",
        string="Allowed Groups",
        help="Restrict AI access to this model to users belonging to at least one selected group. The check is an intersection: "
        "a user must be a member of at least one selected group, otherwise every operation on this model is blocked. "
        "Leave empty to apply no additional group restriction and rely on standard Odoo ACLs and record rules. "
        "This filter narrows access; it never grants access that Odoo ACLs or record rules deny.",
    )

    security_warnings = fields.Text(
        string="Security Warnings",
        compute="_compute_security_warnings",
        help="Computed advisory messages summarizing non-default or potentially risky settings of this configuration "
        "(for example custom regex, disabled strict relations, enabled method execution, disabled inspection or a Mask default policy). "
        "Warnings are informational only and do not change or enforce policy resolution.",
    )

    field_ids = fields.One2many(
        "terpo.ai.confidential.field",
        "config_id",
        string="Fields",
        help="One2many list of field-level policy lines for fields belonging to the selected model. "
        "Each line can override read/write/search/group/sort/aggregate/relation behavior and the masking profile for one field. "
        "A field policy resolves after the model policy: a model Block cannot be overridden by a field Allow; "
        "a field Allow can override a model Mask for read; field Mask/Block strengthen restrictions. "
        "Only fields of the configured model can be selected, and the model cannot be changed while field lines from another model exist.",
    )
    method_ids = fields.One2many(
        "terpo.ai.confidential.method",
        "config_id",
        string="Additional Allowed Methods",
        help="Public methods of this model that additionally extend the AI method executor allowlist. "
        "They are combined with the tool contract methods and the baseline safe allowlist, and are effective only when Allow Method Execution is enabled. "
        "Private methods (names starting with '_') are additionally gated by Allow Private Methods on the tool. "
        "This list does not enable method execution by itself and does not bypass model/field policies or argument validation.",
    )
    field_count = fields.Integer(
        string="Field Policies Count",
        compute="_compute_field_count",
        help="Number of field-level policy lines configured for this model. "
        "It is a UI/list indicator, not the total number of fields on the Odoo model.",
    )

    _sql_constraints = [
        (
            "unique_model",
            "UNIQUE(model_id)",
            "A confidentiality configuration already exists for this model.",
        ),
    ]

    @api.depends("field_ids")
    def _compute_field_count(self):
        for record in self:
            record.field_count = len(record.field_ids)

    @api.depends(
        "read_policy",
        "create_policy",
        "write_policy",
        "unlink_policy",
        "default_policy",
        "profile",
        "regex",
        "strict_relations",
        "preserve_record_ids",
        "allow_inspection",
        "allow_method_execution",
    )
    def _compute_security_warnings(self):
        for record in self:
            warnings = []
            if record.profile == "custom_regex":
                warnings.append(
                    _("Custom regular expressions are restricted; prefer built-in masking profiles.")
                )
            if not record.strict_relations:
                warnings.append(
                    _("Strict relations are disabled: related records may be preserved according to field policies.")
                )
            if record.allow_method_execution:
                warnings.append(
                    _("Method execution is allowed; only explicitly allowlisted methods are executed.")
                )
            if not record.allow_inspection:
                warnings.append(_("Metadata inspection is disabled for this model."))
            if record.default_policy == "mask":
                warnings.append(
                    _("Default 'mask' policy cannot be inherited by write operations; explicit policies are required.")
                )
            record.security_warnings = "\n".join(warnings) if warnings else False

    @api.depends("model_id", "model_id.name", "model_id.model")
    @api.depends_context("lang")
    def _compute_name(self):
        for record in self:
            if record.model_id:
                model_name = record.model_id.name or record.model_id.model
                record.name = f"{model_name} ({record.model_id.model})"
            else:
                record.name = _("New Confidentiality Configuration")

    @api.constrains("model_id")
    def _check_model_change_with_fields(self):
        for record in self:
            wrong_fields = record.field_ids.filtered(
                lambda line, model=record.model_id: line.field_id.model_id != model
            )
            if wrong_fields:
                raise ValidationError(
                    _(
                        "The configuration already contains fields from another "
                        "model. Remove them before changing the model."
                    )
                )

    @api.constrains("create_policy", "write_policy", "unlink_policy", "default_policy")
    def _check_write_mask_policy(self):
        for record in self:
            for op_name in ("create_policy", "write_policy", "unlink_policy"):
                value = record[op_name]
                if value == "mask":
                    raise ValidationError(
                        _("The 'mask' policy is not allowed for operation '%s'.", op_name)
                    )
                if value == "inherit" and record.default_policy == "mask":
                    raise ValidationError(
                        _(
                            "The 'mask' default policy cannot be inherited by operation '%s'. "
                            "Configure an explicit allow or block policy for write operations.",
                            op_name,
                        )
                    )

    @api.constrains("profile", "regex")
    def _check_custom_regex(self):
        for record in self:
            if record.profile != "custom_regex":
                continue
            if not record.regex:
                raise ValidationError(_("A masking regex is required for the custom regex profile."))
            try:
                validate_custom_regex(record.regex)
            except ValueError as error:
                raise ValidationError(_("Invalid masking regex: %(error)s", error=error)) from error

    @api.model_create_multi
    def create(self, vals_list):
        records = super().create(vals_list)
        self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
        for record, vals in zip(records, vals_list):
            self._audit_config_change("config_create", record, list(vals.keys()))
        return records

    def write(self, vals):
        result = super().write(vals)
        if any(
            key in vals
            for key in (
                "model_id",
                "profile",
                "regex",
                "replacement",
                "default_policy",
                "read_policy",
                "create_policy",
                "write_policy",
                "unlink_policy",
                "allow_inspection",
                "allow_method_execution",
                "strict_relations",
                "preserve_record_ids",
                "allow_group_ids",
                "method_ids",
            )
        ):
            self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
            for record in self:
                record._audit_config_change("config_write", record, list(vals.keys()))
        return result

    def unlink(self):
        records_info = [
            (record.model_id.model if record.model_id else None, record.id) for record in self
        ]
        result = super().unlink()
        self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
        for model_name, _record_id in records_info:
            self.env["terpo.ai.confidential.audit.service"].log(
                "allowed",
                model_name=model_name,
                operation="config_unlink",
                reason_code="configuration_changed",
                source="config",
                event_type="config",
            )
        return result

    def _audit_config_change(self, operation, record, field_names=None):
        self.env["terpo.ai.confidential.audit.service"].log(
            "allowed",
            model_name=record.model_id.model if record.model_id else None,
            operation=operation,
            reason_code="configuration_changed",
            field_names=field_names or [],
            source="config",
            policy_version=str(record.write_date or ""),
            event_type="config",
        )
