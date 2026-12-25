CREATE OR REPLACE FUNCTION protect_audit_log() RETURNS trigger AS $$
BEGIN
 RAISE EXCEPTION 'audit_logs are append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS protect_audit_log_update ON audit_logs;
DROP TRIGGER IF EXISTS protect_audit_log_delete ON audit_logs;

CREATE TRIGGER protect_audit_log_update BEFORE UPDATE ON audit_logs
 FOR EACH ROW EXECUTE FUNCTION protect_audit_log();
CREATE TRIGGER protect_audit_log_delete BEFORE DELETE ON audit_logs
 FOR EACH ROW EXECUTE FUNCTION protect_audit_log();
