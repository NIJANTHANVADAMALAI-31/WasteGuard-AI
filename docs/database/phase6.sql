CREATE INDEX waste_status_idx ON waste_lots(status,updated_at);
CREATE INDEX waste_location_idx ON waste_locations(location_id);
CREATE INDEX notification_unread_idx ON notifications(user_id) WHERE read_at IS NULL;
CREATE INDEX audit_at_idx ON audit_logs(at);
CREATE VIEW report_waste_by_location AS SELECT l.location_id, w.status, count(*) AS total FROM waste_lots w JOIN waste_locations l ON l.waste_id=w.id GROUP BY 1,2;
CREATE FUNCTION audit_append_only() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'APPEND_ONLY'; END $$;
CREATE TRIGGER audit_guard BEFORE UPDATE OR DELETE ON audit_logs FOR EACH ROW EXECUTE FUNCTION audit_append_only();
