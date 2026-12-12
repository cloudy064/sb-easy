-- One operator-configured destination. Never persist the URL, signing key,
-- host names or error details. Queue changes commit with the alert itself.
CREATE TABLE alert_delivery (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    destination TEXT NOT NULL DEFAULT '',
    invalid INTEGER NOT NULL DEFAULT 0,
    last_attempt INTEGER NOT NULL DEFAULT 0,
    last_success INTEGER NOT NULL DEFAULT 0,
    last_status INTEGER NOT NULL DEFAULT 0,
    failures INTEGER NOT NULL DEFAULT 0,
    retry_at INTEGER NOT NULL DEFAULT 0
);
INSERT INTO alert_delivery(id) VALUES(1);

CREATE TABLE alert_outbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL REFERENCES observability_alerts(id) ON DELETE CASCADE,
    phase TEXT NOT NULL CHECK (phase IN ('opened', 'resolved')),
    occurred_at INTEGER NOT NULL,
    UNIQUE (alert_id, phase)
);
CREATE TRIGGER alert_queue_open AFTER INSERT ON observability_alerts
WHEN NEW.resolved_at IS NULL AND (SELECT destination FROM alert_delivery WHERE id=1) <> ''
BEGIN
    INSERT INTO alert_outbox(alert_id, phase, occurred_at) VALUES(NEW.id, 'opened', NEW.opened_at);
END;
CREATE TRIGGER alert_queue_resolve AFTER UPDATE OF resolved_at ON observability_alerts
WHEN OLD.resolved_at IS NULL AND NEW.resolved_at IS NOT NULL
     AND (SELECT destination FROM alert_delivery WHERE id=1) <> ''
BEGIN
    INSERT INTO alert_outbox(alert_id, phase, occurred_at) VALUES(NEW.id, 'resolved', NEW.resolved_at);
END;
