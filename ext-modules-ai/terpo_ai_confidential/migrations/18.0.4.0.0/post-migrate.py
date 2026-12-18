import logging

from odoo import SUPERUSER_ID, api

from odoo.addons.terpo_ai_confidential.hooks import ensure_standard_tool_contracts

_logger = logging.getLogger(__name__)

OBSOLETE_XMLIDS = (
    "menu_terpo_ai_confidential_tool",
    "menu_terpo_ai_unconfigured_tools",
    "action_terpo_ai_confidential_tool",
    "action_terpo_ai_unconfigured_tools",
    "view_terpo_ai_confidential_tool_tree",
    "view_terpo_ai_confidential_tool_form",
    "view_terpo_ai_confidential_tool_search",
    "view_terpo_ai_unconfigured_tools_tree",
    "rule_terpo_ai_confidential_tool_manager",
    "tool_contract_odoo_record_retriever",
    "tool_contract_odoo_record_creator",
    "tool_contract_odoo_record_updater",
    "tool_contract_odoo_record_unlinker",
    "tool_contract_odoo_model_inspector",
    "tool_contract_odoo_model_method_executor",
    "access_terpo_ai_confidential_tool_manager",
    "access_terpo_ai_confidential_tool_system",
)


def _table_exists(cr, table_name):
    cr.execute(
        "SELECT 1 FROM information_schema.tables WHERE table_name = %s",
        (table_name,),
    )
    return bool(cr.fetchone())


def _column_exists(cr, table_name, column_name):
    cr.execute(
        "SELECT 1 FROM information_schema.columns WHERE table_name = %s AND column_name = %s",
        (table_name, column_name),
    )
    return bool(cr.fetchone())


def _drop_legacy_columns(cr):
    dropped = []
    for table_name, columns in (
        ("terpo_ai_confidential", ("confidential", "policy")),
        ("terpo_ai_confidential_field", ("policy",)),
    ):
        if not _table_exists(cr, table_name):
            continue
        for column_name in columns:
            if _column_exists(cr, table_name, column_name):
                cr.execute(
                    'ALTER TABLE "%s" DROP COLUMN IF EXISTS "%s" CASCADE'
                    % (table_name, column_name)
                )
                dropped.append("%s.%s" % (table_name, column_name))
    return dropped


def _migrate_old_tool_contracts(cr, env):
    migrated = 0
    if not _table_exists(cr, "terpo_ai_confidential_tool"):
        return migrated
    allowed_models_table = _table_exists(cr, "terpo_ai_confidential_tool_model_rel")
    cr.execute(
        "SELECT id, tool_id, mode, active, blocked, allow_all_models, "
        "allowed_operations, allowed_fields, allowed_methods, constraints_json, "
        "requires_admin_approval, admin_approved, note "
        "FROM terpo_ai_confidential_tool"
    )
    for row in cr.fetchall():
        (
            old_id,
            tool_id,
            mode,
            active,
            blocked,
            allow_all_models,
            allowed_operations,
            allowed_fields,
            allowed_methods,
            constraints_json,
            requires_admin_approval,
            admin_approved,
            note,
        ) = row
        if not tool_id:
            continue
        tool = env["terpo.ai.tool"].with_context(active_test=False).browse(tool_id).exists()
        if not tool:
            continue
        model_ids = []
        if allowed_models_table:
            cr.execute(
                "SELECT model_id FROM terpo_ai_confidential_tool_model_rel WHERE contract_id = %s",
                (old_id,),
            )
            model_ids = [item[0] for item in cr.fetchall()]
        tool.write(
            {
                "confidential_mode": mode or "declarative",
                "confidential_contract_active": bool(active),
                "confidential_blocked": bool(blocked),
                "confidential_allow_all_models": bool(allow_all_models),
                "confidential_allowed_model_ids": [(6, 0, model_ids)],
                "confidential_allowed_operations": allowed_operations or "",
                "confidential_allowed_fields": allowed_fields or "{}",
                "confidential_allowed_methods": allowed_methods or "{}",
                "confidential_constraints_json": constraints_json or "{}",
                "confidential_requires_admin_approval": bool(requires_admin_approval),
                "confidential_admin_approved": bool(admin_approved),
                "confidential_note": note or False,
            }
        )
        migrated += 1
    return migrated


def _cleanup_obsolete_records(cr, env):
    if _table_exists(cr, "terpo_ai_confidential_tool_model_rel"):
        cr.execute("DROP TABLE terpo_ai_confidential_tool_model_rel")
    if _table_exists(cr, "terpo_ai_confidential_tool"):
        cr.execute("DROP TABLE terpo_ai_confidential_tool")
    Data = env["ir.model.data"].sudo()
    for xmlid in OBSOLETE_XMLIDS:
        data = Data.search(
            [("module", "=", "terpo_ai_confidential"), ("name", "=", xmlid)], limit=1
        )
        if not data:
            continue
        if data.model in ("ir.ui.menu", "ir.actions.act_window", "ir.ui.view", "ir.rule", "ir.model.access"):
            record = env[data.model].sudo().browse(data.res_id).exists()
            if record:
                record.unlink()
        data.unlink()
    cr.execute("SELECT id FROM ir_model WHERE model = %s", ("terpo.ai.confidential.tool",))
    for (old_model_id,) in cr.fetchall():
        cr.execute("DELETE FROM ir_model_fields WHERE model_id = %s", (old_model_id,))
        cr.execute("DELETE FROM ir_model WHERE id = %s", (old_model_id,))
    cr.execute(
        "DELETE FROM ir_model_data WHERE model = %s",
        ("terpo.ai.confidential.tool",),
    )


def migrate(cr, version):
    if not version:
        return
    env = api.Environment(cr, SUPERUSER_ID, {})
    dropped = _drop_legacy_columns(cr)
    migrated_contracts = _migrate_old_tool_contracts(cr, env)
    _cleanup_obsolete_records(cr, env)
    initialized = ensure_standard_tool_contracts(env)
    _logger.info(
        "TERPO AI Confidential 18.0.4 migration: dropped legacy columns %s, migrated %s tool contracts, initialized standard contracts %s",
        dropped,
        migrated_contracts,
        initialized,
    )
