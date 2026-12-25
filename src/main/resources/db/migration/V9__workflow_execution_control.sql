ALTER TABLE workflow_executions ADD COLUMN next_node_id VARCHAR(80);
ALTER TABLE workflow_executions ADD COLUMN context_json TEXT;
ALTER TABLE workflow_executions ADD COLUMN deadline_at TIMESTAMP;
ALTER TABLE workflow_executions ADD COLUMN event_fingerprint VARCHAR(64);
ALTER TABLE workflow_executions ADD COLUMN partial BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE workflow_node_executions ALTER COLUMN completed_at DROP NOT NULL;
CREATE INDEX idx_workflow_execution_deadline ON workflow_executions(status, deadline_at);
