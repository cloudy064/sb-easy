-- Older agents could pull the same pending record until they acknowledged it.
-- We cannot distinguish an offline device from a lost acknowledgement.
ALTER TABLE host_commands ADD COLUMN deadline_at TEXT;
ALTER TABLE host_commands ADD COLUMN dispatched_at TEXT;
ALTER TABLE host_commands ADD COLUMN cancelled_at TEXT;
ALTER TABLE host_commands ADD COLUMN retry_of TEXT;
UPDATE host_commands SET status = 'unconfirmed' WHERE status = 'pending';

CREATE UNIQUE INDEX idx_host_command_retry ON host_commands(retry_of) WHERE retry_of IS NOT NULL;
CREATE UNIQUE INDEX idx_host_command_active ON host_commands(host_id, command)
    WHERE status IN ('pending', 'dispatched');
CREATE INDEX idx_host_command_history ON host_commands(host_id, created_at);
CREATE TRIGGER host_commands_on_delete AFTER DELETE ON hosts BEGIN
    DELETE FROM host_commands WHERE host_id = OLD.id;
END;
