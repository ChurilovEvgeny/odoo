/** @odoo-module **/

import { Component, onPatched, onWillStart, useState } from "@odoo/owl";
import { registry } from "@web/core/registry";
import { useService } from "@web/core/utils/hooks";
import { standardFieldProps } from "@web/views/fields/standard_field_props";

export class ConfidentialMethodsField extends Component {
    static template = "terpo_ai_confidential.ConfidentialMethodsField";
    static props = { ...standardFieldProps };

    setup() {
        this.orm = useService("orm");
        this.state = useState({ options: [], open: false });
        this.lastContextKey = "";
        onWillStart(async () => {
            await this.loadOptions();
        });
        onPatched(async () => {
            const key = this.contextKey;
            if (key !== this.lastContextKey) {
                await this.loadOptions();
            }
        });
    }

    get contextKey() {
        const record = this.props.record;
        const modelData = record.data.confidential_allowed_model_ids;
        const ids = modelData && modelData.currentIds ? [...modelData.currentIds].sort((a, b) => a - b) : [];
        return `${ids.join(",")}|${Boolean(record.data.confidential_allow_all_models)}`;
    }

    get rawValue() {
        return this.props.record.data[this.props.name];
    }

    get mapping() {
        let parsed = this.rawValue;
        if (typeof parsed === "string") {
            try {
                parsed = JSON.parse(parsed || "{}");
            } catch {
                parsed = {};
            }
        }
        if (Array.isArray(parsed)) {
            return { "*": parsed.filter((item) => typeof item === "string") };
        }
        if (parsed && typeof parsed === "object") {
            return { ...parsed };
        }
        return {};
    }

    get selected() {
        const methods = this.mapping["*"];
        return Array.isArray(methods)
            ? methods.filter((item) => typeof item === "string")
            : [];
    }

    get availableOptions() {
        const selected = new Set(this.selected);
        return this.state.options.filter((option) => !selected.has(option));
    }

    async loadOptions() {
        const record = this.props.record;
        const modelData = record.data.confidential_allowed_model_ids;
        const modelIds = modelData && modelData.currentIds ? [...modelData.currentIds] : [];
        const allowAll = Boolean(record.data.confidential_allow_all_models);
        this.lastContextKey = this.contextKey;
        this.state.options = await this.orm.call(
            "terpo.ai.tool",
            "get_confidential_method_options",
            [modelIds, allowAll]
        );
    }

    toggleOpen() {
        this.state.open = !this.state.open;
    }

    addMethod(method) {
        this.save([...this.selected, method]);
        this.state.open = false;
    }

    removeMethod(method) {
        this.save(this.selected.filter((item) => item !== method));
    }

    async save(methods) {
        // Preserve per-model mappings untouched.  Editing this field only
        // changes the global "*" entry; it must never flatten per-model rules
        // into a broader wildcard permission.
        const mapping = this.mapping;
        mapping["*"] = methods;
        await this.props.record.update({ [this.props.name]: JSON.stringify(mapping) });
    }
}

export const confidentialMethodsField = {
    component: ConfidentialMethodsField,
    displayName: "Confidential Methods",
    supportedTypes: ["text", "json"],
};

registry.category("fields").add("confidential_methods_tags", confidentialMethodsField);
