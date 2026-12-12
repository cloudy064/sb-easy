-- NULL host_id is the shared Default profile. Keep only the editable source,
-- never a rendered device config with injected credentials.
CREATE TABLE config_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id TEXT REFERENCES hosts(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    saved_at INTEGER NOT NULL DEFAULT (CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)),
    name TEXT, template TEXT, mode TEXT, rule_script TEXT, rule_script_enabled INTEGER,
    created_at TEXT, updated_at TEXT,
    patch TEXT, agent_settings TEXT
);
CREATE INDEX config_history_scope ON config_history(host_id, id DESC);

-- Capture the outgoing version before 020 advances the source clock.
CREATE TRIGGER config_history_default BEFORE UPDATE ON config_profiles
WHEN OLD.id = 'default' AND (
    OLD.name IS NOT NEW.name OR OLD.template IS NOT NEW.template OR OLD.mode IS NOT NEW.mode
    OR OLD.rule_script IS NOT NEW.rule_script OR OLD.rule_script_enabled IS NOT NEW.rule_script_enabled
) BEGIN
    INSERT INTO config_history(version, name, template, mode, rule_script, rule_script_enabled, created_at, updated_at)
    VALUES ((SELECT version FROM config_sync_clock WHERE id = 1),
            OLD.name, OLD.template, OLD.mode, OLD.rule_script, OLD.rule_script_enabled, OLD.created_at, OLD.updated_at);
END;

CREATE TRIGGER config_history_device BEFORE UPDATE OF patch, agent_settings ON device_config_sync
WHEN OLD.patch IS NOT NEW.patch OR OLD.agent_settings IS NOT NEW.agent_settings BEGIN
    INSERT INTO config_history(host_id, version, patch, agent_settings)
    VALUES (OLD.host_id, OLD.patch_version, OLD.patch, OLD.agent_settings);
END;

-- Keep each scope independent. An aborted save also rolls back any pruning.
CREATE TRIGGER config_history_retention AFTER INSERT ON config_history BEGIN
    DELETE FROM config_history WHERE id IN (
        SELECT id FROM config_history WHERE host_id IS NEW.host_id ORDER BY id DESC LIMIT -1 OFFSET 20
    );
END;
