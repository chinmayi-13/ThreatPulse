-- Backfill older incidents with their base risk only; no evidence recomputation.
-- Existing severity (including manual overrides), status, notes and description stay intact.
USE threatpulse;
SET @tp_old_safe_updates = @@SESSION.SQL_SAFE_UPDATES;
SET SESSION SQL_SAFE_UPDATES = 0;
START TRANSACTION;
UPDATE incidents
SET risk_score = CASE threat_type
    WHEN 'brute_force' THEN 70
    WHEN 'dos_flood' THEN 75
    WHEN 'payload' THEN 55
    WHEN 'anomaly' THEN 40
END,
explanation = CONCAT(COALESCE(explanation, ''),
    ' Risk policy v1 (historical): base points only; additional evidence was not recomputed. ',
    'Heuristic review priority, not attack probability.')
WHERE risk_score IS NULL
AND threat_type IN ('brute_force', 'dos_flood', 'payload', 'anomaly');
COMMIT;
SET SESSION SQL_SAFE_UPDATES = @tp_old_safe_updates;
-- Safe to rerun: only previously unscored records are updated.
SELECT incident_id, threat_type, severity, risk_score FROM incidents ORDER BY incident_id;
