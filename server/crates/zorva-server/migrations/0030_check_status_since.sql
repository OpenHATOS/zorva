-- Keep the start of the current status independently of individual evaluations.
ALTER TABLE check_results ADD COLUMN status_since TIMESTAMPTZ;

UPDATE check_results AS result
SET status_since = COALESCE(
    (SELECT MAX(change.changed_at)
     FROM check_result_changes AS change
     WHERE change.device_id = result.device_id
       AND change.check_id = result.check_id
       AND change.new_status = result.status),
    result.evaluated_at
);

ALTER TABLE check_results ALTER COLUMN status_since SET NOT NULL;
ALTER TABLE check_results ALTER COLUMN status_since SET DEFAULT now();
