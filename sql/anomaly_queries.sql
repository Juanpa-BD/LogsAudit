-- 1. Intentos de login fallidos por usuario e IP
SELECT
    user,
    src_ip,
    country,
    COUNT(*) AS failed_attempts,
    MIN(timestamp_utc) AS first_seen_utc,
    MAX(timestamp_utc) AS last_seen_utc
FROM events
WHERE action = 'login' AND status = 'failed'
GROUP BY user, src_ip, country
HAVING COUNT(*) >= 3
ORDER BY failed_attempts DESC;

-- 2. Transferencias exitosas y clasificación por monto
SELECT
    event_id,
    timestamp_utc,
    user,
    src_ip,
    country,
    amount,
    CASE
        WHEN amount >= 500000 THEN 'HIGH_AMOUNT'
        WHEN amount >= 100000 THEN 'MEDIUM_AMOUNT'
        ELSE 'NORMAL_AMOUNT'
    END AS amount_tier
FROM events
WHERE action = 'transfer' AND status = 'success'
ORDER BY amount DESC;