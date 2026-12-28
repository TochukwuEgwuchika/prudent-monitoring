<?php
declare(strict_types=1);

/*
 * Lightweight environment loader. Existing process/server environment values
 * take precedence over values in .env. Set APP_ENV_FILE to keep secrets outside
 * the document root on shared hosting.
 */
function load_app_environment(): void
{
    $configuredPath = getenv('APP_ENV_FILE');
    $envPath = is_string($configuredPath) && $configuredPath !== ''
        ? $configuredPath
        : __DIR__ . '/.env';

    if (!is_file($envPath) || !is_readable($envPath)) {
        return;
    }

    $lines = @file($envPath, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if (!is_array($lines)) {
        return;
    }

    foreach ($lines as $line) {
        $line = trim($line);
        if ($line === '' || str_starts_with($line, '#')) {
            continue;
        }
        if (str_starts_with($line, 'export ')) {
            $line = trim(substr($line, 7));
        }
        $separator = strpos($line, '=');
        if ($separator === false) {
            continue;
        }
        $name = trim(substr($line, 0, $separator));
        $value = trim(substr($line, $separator + 1));
        $existingValue = getenv($name);
        if (
            !preg_match('/^[A-Z_][A-Z0-9_]*$/i', $name) ||
            ($existingValue !== false && trim((string)$existingValue) !== '')
        ) {
            continue;
        }
        if (strlen($value) >= 2) {
            $first = $value[0];
            $last = substr($value, -1);
            if (($first === '"' && $last === '"') || ($first === "'" && $last === "'")) {
                $value = substr($value, 1, -1);
            } else {
                $value = preg_replace('/\\s+#.*$/', '', $value);
            }
        }
        putenv($name . '=' . $value);
        $_ENV[$name] = $value;
    }
}

load_app_environment();
ini_set('display_errors', '0');
ini_set('log_errors', '1');
date_default_timezone_set('Africa/Lagos');

$isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
    || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
if (PHP_VERSION_ID >= 70300) {
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'secure' => $isHttps,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
}
ini_set('session.use_strict_mode', '1');
ini_set('session.cookie_httponly', '1');
session_start();

if (!headers_sent()) {
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: SAMEORIGIN');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
}

/* ============================================================
   PRUDENT MONITORING — SINGLE-FILE MVP
   PHP + persistent SQL storage + authenticated market data + labelled simulation
   ============================================================ */

function protect_runtime_directory(string $directory): void
{
    if (!is_dir($directory)) {
        return;
    }
    $denyFile = rtrim($directory, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . '.htaccess';
    if (!is_file($denyFile)) {
        @file_put_contents($denyFile, "Require all denied\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n");
    }
}

function app_env(string $name, string $default = ''): string
{
    $value = getenv($name);
    return $value === false ? $default : (string)$value;
}

function db_driver(): string
{
    // This deployment uses local SQLite; MySQL environment settings are ignored.
    return 'sqlite';
}

function db(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }

    try {
        if (db_driver() === 'mysql') {
            $host = app_env('DB_HOST');
            $database = app_env('DB_DATABASE');
            $username = app_env('DB_USERNAME');
            $password = app_env('DB_PASSWORD');
            $port = app_env('DB_PORT', '3306');
            if ($host === '' || $database === '' || $username === '') {
                throw new RuntimeException('Required database configuration is missing.');
            }
            if (!ctype_digit($port) || (int)$port < 1 || (int)$port > 65535) {
                throw new RuntimeException('Database port configuration is invalid.');
            }
            $dsn = 'mysql:host=' . $host . ';port=' . $port . ';dbname=' . $database . ';charset=utf8mb4';
            $pdo = new PDO($dsn, $username, $password, [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false,
                PDO::ATTR_STRINGIFY_FETCHES => false,
            ]);
            return $pdo;
        }

        if (db_driver() !== 'sqlite') {
            throw new RuntimeException('Unsupported database driver.');
        }
        $dir = __DIR__ . '/data';
        if (!is_dir($dir)) {
            @mkdir($dir, 0775, true);
        }
        protect_runtime_directory($dir);
        $path = $dir . '/prudent.sqlite';
        if (!is_writable($dir)) {
            $path = sys_get_temp_dir() . '/prudent_monitoring.sqlite';
        }
        $pdo = new PDO('sqlite:' . $path);
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
        $pdo->exec('PRAGMA foreign_keys = ON');
        return $pdo;
    } catch (PDOException $e) {
        // Deliberately log only the SQLSTATE. Driver messages can contain host or
        // database details and must never be returned to the browser.
        error_log('Prudent Monitoring database connection failed; SQLSTATE ' . (string)$e->getCode());
        throw new RuntimeException('Database connection unavailable. Check the server-side database configuration.');
    }
}

function mysql_schema_sql(string $sql): string
{
    $sql = preg_replace('/INTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT/i', 'BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY', $sql);
    $longTextColumns = ['summary', 'findings', 'note', 'details', 'message', 'action', 'history_json', 'file_path', 'caption'];
    $sql = preg_replace_callback('/\b([a-z_][a-z0-9_]*)\s+TEXT\b/i', function ($m) use ($longTextColumns) {
        return $m[1] . (in_array(strtolower($m[1]), $longTextColumns, true) ? ' LONGTEXT' : ' VARCHAR(255)');
    }, $sql);
    $sql = preg_replace('/\bINTEGER\b/i', 'BIGINT', $sql);
    $sql = preg_replace('/\bREAL\b/i', 'DOUBLE', $sql);
    $sql = preg_replace('/\bkey\s+VARCHAR\(255\)\s+PRIMARY\s+KEY/i', 'setting_key VARCHAR(190) PRIMARY KEY', $sql);
    return $sql;
}

function ensure_schema_index(string $table, string $index, string $columns): void
{
    $pdo = db();
    if (db_driver() === 'mysql') {
        $check = $pdo->prepare('SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?');
        $check->execute([$table, $index]);
        if ((int)$check->fetchColumn() === 0) {
            $pdo->exec("CREATE INDEX {$index} ON {$table} ({$columns})");
        }
        return;
    }
    $pdo->exec("CREATE INDEX IF NOT EXISTS {$index} ON {$table} ({$columns})");
}

function upload_dir(): string
{
    $dir = __DIR__ . '/uploads';
    if (!is_dir($dir)) {
        @mkdir($dir, 0775, true);
    }
    protect_runtime_directory($dir);
    if (!is_writable($dir)) {
        $dir = sys_get_temp_dir() . '/prudent_uploads';
        if (!is_dir($dir)) {
            @mkdir($dir, 0775, true);
        }
        protect_runtime_directory($dir);
    }
    return $dir;
}

function init_db(): void
{
    $pdo = db();
    $stmts = [
        "CREATE TABLE IF NOT EXISTS investors (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            contact_name TEXT,
            email TEXT,
            created_at TEXT NOT NULL
        )",
        "CREATE TABLE IF NOT EXISTS investees (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            sector TEXT,
            contact_name TEXT,
            email TEXT,
            created_at TEXT NOT NULL
        )",
        "CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('prudent','investor','investee')),
            investor_id INTEGER,
            investee_id INTEGER,
            created_at TEXT NOT NULL
        )",
        "CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ref TEXT NOT NULL UNIQUE,
            investee_id INTEGER NOT NULL,
            commodity TEXT NOT NULL,
            commodity_unit TEXT NOT NULL DEFAULT 'metric tonne',
            capital_deployed REAL NOT NULL DEFAULT 0,
            expected_procurement_volume REAL NOT NULL DEFAULT 0,
            procurement_deviation_threshold REAL NOT NULL DEFAULT 10,
            procurement_price REAL NOT NULL DEFAULT 0,
            projected_selling_price REAL NOT NULL DEFAULT 0,
            start_date TEXT,
            maturity_date TEXT,
            status TEXT NOT NULL DEFAULT 'active',
            created_by INTEGER,
            created_at TEXT NOT NULL
        )",
        "CREATE TABLE IF NOT EXISTS transaction_investors (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            transaction_id INTEGER NOT NULL,
            investor_id INTEGER NOT NULL,
            contract_ref TEXT,
            access_status TEXT NOT NULL DEFAULT 'active',
            granted_at TEXT NOT NULL,
            UNIQUE(transaction_id, investor_id)
        )",
        "CREATE TABLE IF NOT EXISTS milestones (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            transaction_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            due_date TEXT,
            target_value REAL,
            unit TEXT,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at TEXT NOT NULL
        )",
        "CREATE TABLE IF NOT EXISTS monitoring_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            transaction_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            summary TEXT,
            verified_procurement_volume REAL,
            market_price_observation REAL,
            findings TEXT,
            status TEXT NOT NULL DEFAULT 'draft',
            version INTEGER NOT NULL DEFAULT 1,
            parent_report_id INTEGER,
            superseded_by INTEGER,
            created_by INTEGER,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            verified_by INTEGER,
            verified_at TEXT,
            published_at TEXT
        )",
        "CREATE TABLE IF NOT EXISTS report_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            report_id INTEGER NOT NULL,
            action TEXT NOT NULL,
            note TEXT,
            user_id INTEGER,
            created_at TEXT NOT NULL
        )",
        "CREATE TABLE IF NOT EXISTS evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            transaction_id INTEGER NOT NULL,
            report_id INTEGER,
            file_name TEXT NOT NULL,
            file_path TEXT,
            mime_type TEXT,
            caption TEXT,
            uploaded_by INTEGER,
            uploaded_at TEXT NOT NULL
        )",
        "CREATE TABLE IF NOT EXISTS recommendations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            transaction_id INTEGER NOT NULL,
            report_id INTEGER,
            title TEXT NOT NULL,
            action TEXT NOT NULL,
            priority TEXT NOT NULL DEFAULT 'medium',
            status TEXT NOT NULL DEFAULT 'open',
            created_by INTEGER,
            created_at TEXT NOT NULL
        )",
        "CREATE TABLE IF NOT EXISTS repayments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            transaction_id INTEGER NOT NULL,
            amount REAL NOT NULL,
            repayment_date TEXT NOT NULL,
            reference TEXT,
            notes TEXT,
            recorded_by INTEGER,
            created_at TEXT NOT NULL
        )",
        "CREATE TABLE IF NOT EXISTS risk_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            transaction_id INTEGER NOT NULL,
            alert_type TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'medium',
            title TEXT NOT NULL,
            message TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'open',
            detected_at TEXT NOT NULL,
            resolved_at TEXT
        )",
        "CREATE TABLE IF NOT EXISTS market_prices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            commodity TEXT NOT NULL UNIQUE,
            symbol TEXT,
            price REAL,
            currency TEXT,
            unit TEXT,
            source TEXT,
            source_url TEXT,
            is_simulated INTEGER NOT NULL DEFAULT 0,
            fetched_at TEXT,
            previous_price REAL,
            change_pct REAL,
            history_json TEXT
        )",
        "CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT NOT NULL,
            entity TEXT,
            entity_id INTEGER,
            details TEXT,
            ip_address TEXT,
            created_at TEXT NOT NULL
        )",
        "CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT
        )",
    ];
    foreach ($stmts as $sql) {
        $pdo->exec(db_driver() === 'mysql' ? mysql_schema_sql($sql) : $sql);
    }

    // Expanded operational workflow: additive SQLite migrations only.
    $pdo->exec("CREATE TABLE IF NOT EXISTS commercial_activities (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        transaction_id INTEGER NOT NULL,
        activity_type TEXT NOT NULL,
        activity_date TEXT NOT NULL,
        description TEXT NOT NULL,
        quantity REAL,
        unit TEXT,
        responsible_party TEXT,
        status TEXT NOT NULL DEFAULT 'completed',
        evidence_reference TEXT,
        created_by INTEGER,
        created_at TEXT NOT NULL
    )");
    $pdo->exec("CREATE INDEX IF NOT EXISTS idx_activities_transaction_date ON commercial_activities (transaction_id, activity_date)");
    $migrationColumns = [
        'investors' => [
            'phone' => 'TEXT', 'address' => 'TEXT', 'notes' => 'TEXT', 'status' => "TEXT NOT NULL DEFAULT 'active'"
        ],
        'investees' => [
            'phone' => 'TEXT', 'address' => 'TEXT', 'notes' => 'TEXT', 'status' => "TEXT NOT NULL DEFAULT 'active'"
        ],
        'transaction_investors' => ['capital_contribution' => 'REAL NOT NULL DEFAULT 0'],
        'monitoring_reports' => ['submitted_at' => 'TEXT'],
    ];
    foreach ($migrationColumns as $tableName => $columnsToAdd) {
        $existingColumns = $pdo->query('PRAGMA table_info(' . $tableName . ')')->fetchAll(PDO::FETCH_ASSOC);
        $existingNames = array_column($existingColumns, 'name');
        foreach ($columnsToAdd as $columnName => $columnType) {
            if (!in_array($columnName, $existingNames, true)) {
                $pdo->exec('ALTER TABLE ' . $tableName . ' ADD COLUMN ' . $columnName . ' ' . $columnType);
            }
        }
    }

    // Additive market-data migration; never drops or rewrites existing records.
    if (db_driver() === 'mysql') {
        $columnCheck = $pdo->prepare("SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'market_prices' AND column_name = 'observed_at'");
        $columnCheck->execute();
        $hasObservedAt = (int)$columnCheck->fetchColumn() > 0;
    } else {
        $marketColumns = $pdo->query("PRAGMA table_info(market_prices)")->fetchAll(PDO::FETCH_ASSOC);
        $hasObservedAt = false;
        foreach ($marketColumns as $column) {
            if (($column['name'] ?? '') === 'observed_at') {
                $hasObservedAt = true;
                break;
            }
        }
    }
    if (!$hasObservedAt) {
        $pdo->exec("ALTER TABLE market_prices ADD COLUMN observed_at " . (db_driver() === 'mysql' ? 'VARCHAR(255)' : 'TEXT'));
    }

    // Query-path indexes improve the common portfolio and report lookups.
    ensure_schema_index('transactions', 'idx_transactions_investees', 'investee_id');
    ensure_schema_index('transaction_investors', 'idx_txinvestors_investor_status', 'investor_id, access_status');
    ensure_schema_index('milestones', 'idx_milestones_transaction', 'transaction_id');
    ensure_schema_index('monitoring_reports', 'idx_reports_transaction_status', 'transaction_id, status');
    ensure_schema_index('report_history', 'idx_report_history_report', 'report_id, created_at');
    ensure_schema_index('evidence', 'idx_evidence_transaction_report', 'transaction_id, report_id');
    ensure_schema_index('recommendations', 'idx_recommendations_transaction', 'transaction_id, status');
    ensure_schema_index('repayments', 'idx_repayments_transaction', 'transaction_id, repayment_date');
    ensure_schema_index('risk_alerts', 'idx_alerts_transaction_status', 'transaction_id, status');
    ensure_schema_index('audit_logs', 'idx_audit_created_at', 'created_at');

    // Serialize first-run seeding across simultaneous first requests. The seed
    // marker and all seed rows commit together, so an interrupted seed rolls back.
    $lockAcquired = false;
    if (db_driver() === 'mysql') {
        $lockAcquired = (int)$pdo->query("SELECT GET_LOCK('prudent_monitoring_seed_v1', 15)")->fetchColumn() === 1;
        if (!$lockAcquired) {
            throw new RuntimeException('Application initialization is busy. Please retry shortly.');
        }
    }
    try {
        $settingColumn = db_driver() === 'mysql' ? 'setting_key' : 'key';
        $seedCheck = $pdo->prepare("SELECT value FROM settings WHERE {$settingColumn} = ?");
        $seedCheck->execute(['seed_v1_complete']);
        $seedMarker = $seedCheck->fetchColumn();
        if ($seedMarker === false) {
            $userCount = (int)$pdo->query('SELECT COUNT(*) FROM users')->fetchColumn();
            if ($userCount === 0) {
                $pdo->beginTransaction();
                try {
                    seed_database();
                    $mark = $pdo->prepare("INSERT INTO settings ({$settingColumn}, value) VALUES (?, ?)");
                    $mark->execute(['seed_v1_complete', date('Y-m-d H:i:s')]);
                    $pdo->commit();
                } catch (Throwable $e) {
                    if ($pdo->inTransaction()) {
                        $pdo->rollBack();
                    }
                    throw $e;
                }
            } else {
                // Existing installations are adopted without overwriting data
                // or injecting a second set of demo records.
                $mark = $pdo->prepare("INSERT INTO settings ({$settingColumn}, value) VALUES (?, ?)");
                $mark->execute(['seed_v1_complete', 'existing-data-preserved']);
            }
        }
    } finally {
        if ($lockAcquired) {
            $pdo->query("SELECT RELEASE_LOCK('prudent_monitoring_seed_v1')");
        }
    }
}

function insert_row(string $table, array $data): int
{
    $cols = array_keys($data);
    $placeholders = implode(',', array_fill(0, count($cols), '?'));
    $sql = "INSERT INTO {$table} (" . implode(',', $cols) . ") VALUES ({$placeholders})";
    $stmt = db()->prepare($sql);
    $stmt->execute(array_values($data));
    return (int)db()->lastInsertId();
}

/* ============================================================
   SEED DATA
   ============================================================ */

function seed_database(): void
{
    $now = date('Y-m-d H:i:s');
    $pdo = db();

    $investorA = insert_row('investors', [
        'name' => 'Investor A',
        'contact_name' => 'Ada Okafor',
        'email' => 'investor.a@example.test',
        'created_at' => $now,
    ]);
    $investorB = insert_row('investors', [
        'name' => 'Investor B',
        'contact_name' => 'Bola Adeyemi',
        'email' => 'investor.b@example.test',
        'created_at' => $now,
    ]);

    $alpha = insert_row('investees', [
        'name' => 'Alpha Commodities',
        'sector' => 'Agriculture / Sesame',
        'contact_name' => 'Chidi Nwosu',
        'email' => 'alpha@example.test',
        'created_at' => $now,
    ]);
    $horizon = insert_row('investees', [
        'name' => 'Horizon Trading',
        'sector' => 'Agriculture / Soybeans',
        'contact_name' => 'Hauwa Ibrahim',
        'email' => 'horizon@example.test',
        'created_at' => $now,
    ]);
    $meridian = insert_row('investees', [
        'name' => 'Meridian Minerals',
        'sector' => 'Mining / Lithium',
        'contact_name' => 'Tunde Bakare',
        'email' => 'meridian@example.test',
        'created_at' => $now,
    ]);

    $prudent = insert_row('users', [
        'name' => 'Prudent Monitoring Team',
        'email' => 'prudent@prudentmonitoring.test',
        'password_hash' => password_hash('Prudent#2026', PASSWORD_DEFAULT),
        'role' => 'prudent',
        'created_at' => $now,
    ]);
    insert_row('users', [
        'name' => 'Investor A',
        'email' => 'investor.a@example.test',
        'password_hash' => password_hash('InvestorA#2026', PASSWORD_DEFAULT),
        'role' => 'investor',
        'investor_id' => $investorA,
        'created_at' => $now,
    ]);
    insert_row('users', [
        'name' => 'Investor B',
        'email' => 'investor.b@example.test',
        'password_hash' => password_hash('InvestorB#2026', PASSWORD_DEFAULT),
        'role' => 'investor',
        'investor_id' => $investorB,
        'created_at' => $now,
    ]);
    insert_row('users', [
        'name' => 'Alpha Commodities',
        'email' => 'alpha@example.test',
        'password_hash' => password_hash('Alpha#2026', PASSWORD_DEFAULT),
        'role' => 'investee',
        'investee_id' => $alpha,
        'created_at' => $now,
    ]);
    insert_row('users', [
        'name' => 'Horizon Trading',
        'email' => 'horizon@example.test',
        'password_hash' => password_hash('Horizon#2026', PASSWORD_DEFAULT),
        'role' => 'investee',
        'investee_id' => $horizon,
        'created_at' => $now,
    ]);
    insert_row('users', [
        'name' => 'Meridian Minerals',
        'email' => 'meridian@example.test',
        'password_hash' => password_hash('Meridian#2026', PASSWORD_DEFAULT),
        'role' => 'investee',
        'investee_id' => $meridian,
        'created_at' => $now,
    ]);

    $txAlpha = insert_row('transactions', [
        'ref' => 'ALPHA-SES-001',
        'investee_id' => $alpha,
        'commodity' => 'Sesame',
        'commodity_unit' => 'metric tonne',
        'capital_deployed' => 100000000,
        'expected_procurement_volume' => 100,
        'procurement_deviation_threshold' => 10,
        'procurement_price' => 650000,
        'projected_selling_price' => 900000,
        'start_date' => date('Y-m-d', strtotime('-45 days')),
        'maturity_date' => date('Y-m-d', strtotime('+45 days')),
        'status' => 'active',
        'created_by' => $prudent,
        'created_at' => $now,
    ]);
    $txHorizon = insert_row('transactions', [
        'ref' => 'HORIZON-SOY-001',
        'investee_id' => $horizon,
        'commodity' => 'Soybeans',
        'commodity_unit' => 'metric tonne',
        'capital_deployed' => 50000000,
        'expected_procurement_volume' => 250,
        'procurement_deviation_threshold' => 10,
        'procurement_price' => 450000,
        'projected_selling_price' => 600000,
        'start_date' => date('Y-m-d', strtotime('-30 days')),
        'maturity_date' => date('Y-m-d', strtotime('+60 days')),
        'status' => 'active',
        'created_by' => $prudent,
        'created_at' => $now,
    ]);
    $txMeridian = insert_row('transactions', [
        'ref' => 'MERIDIAN-LI-001',
        'investee_id' => $meridian,
        'commodity' => 'Lithium',
        'commodity_unit' => 'metric tonne',
        'capital_deployed' => 60000000,
        'expected_procurement_volume' => 40,
        'procurement_deviation_threshold' => 10,
        'procurement_price' => 3500000,
        'projected_selling_price' => 4800000,
        'start_date' => date('Y-m-d', strtotime('-20 days')),
        'maturity_date' => date('Y-m-d', strtotime('+90 days')),
        'status' => 'active',
        'created_by' => $prudent,
        'created_at' => $now,
    ]);

    insert_row('transaction_investors', [
        'transaction_id' => $txAlpha,
        'investor_id' => $investorA,
        'contract_ref' => 'INV-A-ALPHA-2026',
        'access_status' => 'active',
        'granted_at' => $now,
    ]);
    insert_row('transaction_investors', [
        'transaction_id' => $txHorizon,
        'investor_id' => $investorA,
        'contract_ref' => 'INV-A-HORIZON-2026',
        'access_status' => 'active',
        'granted_at' => $now,
    ]);
    insert_row('transaction_investors', [
        'transaction_id' => $txMeridian,
        'investor_id' => $investorB,
        'contract_ref' => 'INV-B-MERIDIAN-2026',
        'access_status' => 'active',
        'granted_at' => $now,
    ]);

    insert_row('milestones', [
        'transaction_id' => $txAlpha,
        'title' => 'Complete 100 MT sesame procurement',
        'due_date' => date('Y-m-d', strtotime('+5 days')),
        'target_value' => 100,
        'unit' => 'metric tonne',
        'status' => 'at_risk',
        'created_at' => $now,
    ]);
    insert_row('milestones', [
        'transaction_id' => $txAlpha,
        'title' => 'First principal repayment',
        'due_date' => date('Y-m-d', strtotime('-10 days')),
        'target_value' => 20000000,
        'unit' => 'NGN',
        'status' => 'completed',
        'created_at' => $now,
    ]);
    insert_row('milestones', [
        'transaction_id' => $txHorizon,
        'title' => 'Procure 250 MT soybeans',
        'due_date' => date('Y-m-d', strtotime('+12 days')),
        'target_value' => 250,
        'unit' => 'metric tonne',
        'status' => 'in_progress',
        'created_at' => $now,
    ]);
    insert_row('milestones', [
        'transaction_id' => $txMeridian,
        'title' => 'Lithium off-take agreement',
        'due_date' => date('Y-m-d', strtotime('+8 days')),
        'target_value' => 40,
        'unit' => 'metric tonne',
        'status' => 'pending',
        'created_at' => $now,
    ]);

    insert_row('repayments', [
        'transaction_id' => $txAlpha,
        'amount' => 20000000,
        'repayment_date' => date('Y-m-d', strtotime('-5 days')),
        'reference' => 'REPAY-ALPHA-001',
        'notes' => 'First scheduled principal repayment.',
        'recorded_by' => $prudent,
        'created_at' => $now,
    ]);
    insert_row('repayments', [
        'transaction_id' => $txMeridian,
        'amount' => 10000000,
        'repayment_date' => date('Y-m-d', strtotime('-3 days')),
        'reference' => 'REPAY-MERIDIAN-001',
        'notes' => 'Initial principal repayment.',
        'recorded_by' => $prudent,
        'created_at' => $now,
    ]);

    $alphaReport = insert_row('monitoring_reports', [
        'transaction_id' => $txAlpha,
        'title' => 'Alpha Commodities — Sesame procurement verification',
        'summary' => 'Independent site inspection and volume reconciliation at the Alpha Commodities sesame aggregation hub.',
        'verified_procurement_volume' => 80,
        'market_price_observation' => 850000,
        'findings' => 'Verified procurement of 80 MT against 100 MT expected. Warehouse receipts and weighbridge tickets reconciled to 80 MT. The 20% shortfall is above the contractual 10% deviation threshold.',
        'status' => 'published',
        'version' => 1,
        'created_by' => $prudent,
        'created_at' => date('Y-m-d H:i:s', strtotime('-3 days')),
        'updated_at' => date('Y-m-d H:i:s', strtotime('-2 days')),
        'verified_by' => $prudent,
        'verified_at' => date('Y-m-d H:i:s', strtotime('-2 days')),
        'published_at' => date('Y-m-d H:i:s', strtotime('-2 days')),
    ]);
    report_history_add($alphaReport, 'created', 'Draft monitoring report created', $prudent);
    report_history_add($alphaReport, 'verified_and_published', 'Verified and published by Prudent Monitoring', $prudent);

    insert_row('monitoring_reports', [
        'transaction_id' => $txHorizon,
        'title' => 'Horizon Trading — Soybean procurement verification',
        'summary' => 'Procurement verification for Horizon Trading soybean purchase.',
        'verified_procurement_volume' => 250,
        'market_price_observation' => 580000,
        'findings' => 'Verified 250 MT against 250 MT expected. No material procurement deviation.',
        'status' => 'published',
        'version' => 1,
        'created_by' => $prudent,
        'created_at' => date('Y-m-d H:i:s', strtotime('-4 days')),
        'updated_at' => date('Y-m-d H:i:s', strtotime('-3 days')),
        'verified_by' => $prudent,
        'verified_at' => date('Y-m-d H:i:s', strtotime('-3 days')),
        'published_at' => date('Y-m-d H:i:s', strtotime('-3 days')),
    ]);

    insert_row('recommendations', [
        'transaction_id' => $txAlpha,
        'report_id' => $alphaReport,
        'title' => 'Request updated procurement plan',
        'action' => 'Alpha Commodities should provide a revised procurement plan and evidence of replacement sesame supply within 7 days.',
        'priority' => 'high',
        'status' => 'open',
        'created_by' => $prudent,
        'created_at' => $now,
    ]);

    $demoFile = upload_dir() . '/demo-alpha-inspection.txt';
    @file_put_contents($demoFile, "PRUDENT MONITORING — DEMO EVIDENCE\n\nThis is a fictional seeded inspection note for Alpha Commodities.\nVerified procurement: 80 MT\nExpected procurement: 100 MT\nShortfall: 20%\n");
    if (is_file($demoFile)) {
        insert_row('evidence', [
            'transaction_id' => $txAlpha,
            'report_id' => $alphaReport,
            'file_name' => 'alpha-inspection-note.txt',
            'file_path' => $demoFile,
            'mime_type' => 'text/plain',
            'caption' => 'Seeded demo inspection note for the Alpha Commodities sesame transaction.',
            'uploaded_by' => $prudent,
            'uploaded_at' => $now,
        ]);
    }

    recalculate_transaction_risk($txAlpha);
    recalculate_transaction_risk($txHorizon);
    recalculate_transaction_risk($txMeridian);
}

/* ============================================================
   HELPERS
   ============================================================ */

function e(?string $value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}

function redirect(string $page, array $params = []): void
{
    $url = '?page=' . urlencode($page);
    foreach ($params as $k => $v) {
        $url .= '&' . urlencode((string)$k) . '=' . urlencode((string)$v);
    }
    header('Location: ' . $url);
    exit;
}

function flash(string $message, string $type = 'success'): void
{
    $_SESSION['flash'][] = ['message' => $message, 'type' => $type];
}

function render_flashes(): void
{
    if (empty($_SESSION['flash'])) {
        return;
    }
    foreach ($_SESSION['flash'] as $f) {
        echo '<div class="flash ' . e($f['type']) . '">' . e($f['message']) . '</div>';
    }
    unset($_SESSION['flash']);
}

function csrf_token(): string
{
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf'];
}

function verify_csrf(?string $token): bool
{
    return isset($_SESSION['csrf']) && is_string($token) && hash_equals($_SESSION['csrf'], $token);
}

function current_user(): ?array
{
    static $user = null;
    if (empty($_SESSION['user_id'])) {
        return null;
    }
    if ($user && (int)$user['id'] === (int)$_SESSION['user_id']) {
        return $user;
    }
    $stmt = db()->prepare("SELECT * FROM users WHERE id = ?");
    $stmt->execute([(int)$_SESSION['user_id']]);
    $row = $stmt->fetch();
    if ($row && $row['role'] === 'investor' && !empty($row['investor_id'])) {
        $check = db()->prepare("SELECT status FROM investors WHERE id=?"); $check->execute([(int)$row['investor_id']]);
        if ($check->fetchColumn() === 'inactive') $row = false;
    } elseif ($row && $row['role'] === 'investee' && !empty($row['investee_id'])) {
        $check = db()->prepare("SELECT status FROM investees WHERE id=?"); $check->execute([(int)$row['investee_id']]);
        if ($check->fetchColumn() === 'inactive') $row = false;
    }
    if (!$row) { unset($_SESSION['user_id']); $user = null; return null; }
    $user = $row;
    return $user;
}

function require_login(): array
{
    $user = current_user();
    if (!$user) {
        redirect('login');
    }
    return $user;
}

function require_prudent(): array
{
    $user = require_login();
    if ($user['role'] !== 'prudent') {
        flash('Prudent Monitoring team access is required for that action.', 'danger');
        redirect('dashboard');
    }
    return $user;
}

function require_prudent_transaction(int $transactionId): array
{
    $user = require_prudent();
    $tx = get_transaction($transactionId);
    if (!$tx) {
        flash('Transaction not found.', 'danger');
        redirect('transactions');
    }
    return [$user, $tx];
}


function audit(string $action, ?string $entity = null, ?int $entityId = null, ?string $details = null): void
{
    $user = current_user();
    $stmt = db()->prepare("INSERT INTO audit_logs (user_id, action, entity, entity_id, details, ip_address, created_at) VALUES (?,?,?,?,?,?,?)");
    $stmt->execute([
        $user['id'] ?? null,
        $action,
        $entity,
        $entityId,
        $details,
        $_SERVER['REMOTE_ADDR'] ?? null,
        date('Y-m-d H:i:s'),
    ]);
}

function money($amount): string
{
    return '₦' . number_format((float)$amount, 0);
}

function money2($amount): string
{
    return '₦' . number_format((float)$amount, 2);
}

function pct($value, int $decimals = 1): string
{
    if ($value === null) {
        return '—';
    }
    return number_format((float)$value, $decimals) . '%';
}

function format_date(?string $dt, string $format = 'd M Y'): string
{
    if (!$dt) {
        return '—';
    }
    $ts = strtotime($dt);
    return $ts ? date($format, $ts) : '—';
}

function format_datetime(?string $dt): string
{
    return format_date($dt, 'd M Y, H:i');
}

function role_label(string $role): string
{
    return match ($role) {
        'prudent' => 'Prudent Management',
        'investor' => 'Investor',
        'investee' => 'Investee',
        default => ucfirst($role),
    };
}

function status_badge(string $status): string
{
    $map = [
        'draft' => ['Draft', 'warn'],
        'submitted' => ['Awaiting verification', 'info'],
        'published' => ['Published', 'success'],
        'active' => ['Active', 'success'],
        'closed' => ['Closed', 'muted'],
        'pending' => ['Pending', 'warn'],
        'in_progress' => ['In progress', 'info'],
        'completed' => ['Completed', 'success'],
        'at_risk' => ['At risk', 'danger'],
        'delayed' => ['Delayed', 'danger'],
        'planned' => ['Planned', 'muted'],
        'open' => ['Open', 'danger'],
        'resolved' => ['Resolved', 'success'],
        'done' => ['Done', 'success'],
    ];
    $item = $map[$status] ?? [ucfirst(str_replace('_', ' ', $status)), 'muted'];
    return '<span class="badge ' . e($item[1]) . '">' . e($item[0]) . '</span>';
}

function severity_badge(string $severity): string
{
    $map = ['high' => 'danger', 'medium' => 'warn', 'low' => 'info'];
    return '<span class="badge ' . ($map[$severity] ?? 'muted') . '">' . e(ucfirst($severity)) . '</span>';
}

function priority_badge(string $priority): string
{
    $map = ['high' => 'danger', 'medium' => 'warn', 'low' => 'info'];
    return '<span class="badge ' . ($map[$priority] ?? 'muted') . '">' . e(ucfirst($priority)) . '</span>';
}

/* ============================================================
   ACCESS CONTROL
   ============================================================ */

function user_can_access_transaction(array $user, array $tx): bool
{
    if ($user['role'] === 'prudent') {
        return true;
    }
    if ($user['role'] === 'investor') {
        $stmt = db()->prepare("SELECT 1 FROM transaction_investors WHERE transaction_id = ? AND investor_id = ? AND access_status = 'active' LIMIT 1");
        $stmt->execute([(int)$tx['id'], (int)$user['investor_id']]);
        return (bool)$stmt->fetchColumn();
    }
    if ($user['role'] === 'investee') {
        return (int)$tx['investee_id'] === (int)$user['investee_id'];
    }
    return false;
}

function accessible_transactions(array $user): array
{
    if ($user['role'] === 'prudent') {
        return db()->query("SELECT * FROM transactions ORDER BY created_at DESC, id DESC")->fetchAll();
    }
    if ($user['role'] === 'investor') {
        $stmt = db()->prepare("SELECT t.* FROM transactions t JOIN transaction_investors ti ON ti.transaction_id = t.id WHERE ti.investor_id = ? AND ti.access_status = 'active' ORDER BY t.created_at DESC");
        $stmt->execute([(int)$user['investor_id']]);
        return $stmt->fetchAll();
    }
    if ($user['role'] === 'investee') {
        $stmt = db()->prepare("SELECT * FROM transactions WHERE investee_id = ? ORDER BY created_at DESC");
        $stmt->execute([(int)$user['investee_id']]);
        return $stmt->fetchAll();
    }
    return [];
}

function get_transaction(int $id): ?array
{
    $stmt = db()->prepare("SELECT * FROM transactions WHERE id = ?");
    $stmt->execute([$id]);
    $row = $stmt->fetch();
    return $row ?: null;
}

function get_transaction_by_ref(string $ref): ?array
{
    $stmt = db()->prepare("SELECT * FROM transactions WHERE ref = ?");
    $stmt->execute([$ref]);
    $row = $stmt->fetch();
    return $row ?: null;
}

function get_report(int $id): ?array
{
    $stmt = db()->prepare("SELECT * FROM monitoring_reports WHERE id = ?");
    $stmt->execute([$id]);
    $row = $stmt->fetch();
    return $row ?: null;
}

function get_investors(): array
{
    return db()->query("SELECT * FROM investors ORDER BY name")->fetchAll();
}

function get_investees(): array
{
    return db()->query("SELECT * FROM investees ORDER BY name")->fetchAll();
}

function tx_investors(int $txId): array
{
    $stmt = db()->prepare("SELECT i.*, ti.contract_ref, ti.access_status, ti.granted_at FROM transaction_investors ti JOIN investors i ON i.id = ti.investor_id WHERE ti.transaction_id = ? ORDER BY ti.id");
    $stmt->execute([$txId]);
    return $stmt->fetchAll();
}

function tx_investor_names(int $txId): string
{
    $names = array_column(tx_investors($txId), 'name');
    return $names ? implode(', ', $names) : '—';
}

function tx_investee(int $txId): ?array
{
    $tx = get_transaction($txId);
    if (!$tx) {
        return null;
    }
    $stmt = db()->prepare("SELECT * FROM investees WHERE id = ?");
    $stmt->execute([(int)$tx['investee_id']]);
    $row = $stmt->fetch();
    return $row ?: null;
}

/* ============================================================
   DYNAMIC FINANCIAL + OPERATIONAL CALCULATIONS
   ============================================================ */

function tx_repaid(int $txId): float
{
    $stmt = db()->prepare("SELECT COALESCE(SUM(amount),0) FROM repayments WHERE transaction_id = ?");
    $stmt->execute([$txId]);
    return (float)$stmt->fetchColumn();
}

function tx_outstanding(array $tx): float
{
    return max(0.0, (float)$tx['capital_deployed'] - tx_repaid((int)$tx['id']));
}

function latest_published_report(int $txId): ?array
{
    $stmt = db()->prepare("SELECT * FROM monitoring_reports WHERE transaction_id = ? AND status = 'published' AND superseded_by IS NULL ORDER BY published_at DESC, id DESC LIMIT 1");
    $stmt->execute([$txId]);
    $row = $stmt->fetch();
    return $row ?: null;
}

function tx_verified_volume(int $txId): ?float
{
    $report = latest_published_report($txId);
    if (!$report || $report['verified_procurement_volume'] === null) {
        return null;
    }
    return (float)$report['verified_procurement_volume'];
}

function tx_shortfall_pct(array $tx): ?float
{
    $expected = (float)$tx['expected_procurement_volume'];
    $verified = tx_verified_volume((int)$tx['id']);
    if ($expected <= 0 || $verified === null) {
        return null;
    }
    return max(0.0, (($expected - $verified) / $expected) * 100);
}

function tx_margin(array $tx): array
{
    $verified = tx_verified_volume((int)$tx['id']);
    $volume = $verified ?? (float)$tx['expected_procurement_volume'];
    $cost = $volume * (float)$tx['procurement_price'];
    $revenue = $volume * (float)$tx['projected_selling_price'];
    $margin = $revenue - $cost;
    return [
        'volume' => $volume,
        'cost' => $cost,
        'revenue' => $revenue,
        'margin' => $margin,
        'margin_pct' => $revenue > 0 ? ($margin / $revenue) * 100 : 0,
        'based_on_verified' => $verified !== null,
    ];
}

function portfolio_totals(array $transactions): array
{
    $capital = 0.0;
    $repaid = 0.0;
    $outstanding = 0.0;
    $viewer = current_user();
    foreach ($transactions as $tx) {
        if ($viewer && $viewer['role'] === 'investor') {
            $share = investor_allocation((int)$tx['id'], (int)$viewer['investor_id']);
            $shareRepaid = investor_repaid_share((int)$tx['id'], (int)$viewer['investor_id']);
            $capital += $share;
            $repaid += $shareRepaid;
            $outstanding += max(0.0, $share - $shareRepaid);
        } else {
            $capital += (float)$tx['capital_deployed'];
            $repaid += tx_repaid((int)$tx['id']);
            $outstanding += tx_outstanding($tx);
        }
    }
    return ['capital' => $capital, 'repaid' => $repaid, 'outstanding' => $outstanding, 'count' => count($transactions)];
}

function investor_exposure(int $investorId): float
{
    $stmt = db()->prepare("SELECT t.id, t.status FROM transactions t JOIN transaction_investors ti ON ti.transaction_id=t.id WHERE ti.investor_id=? AND ti.access_status='active' AND t.status!='closed'");
    $stmt->execute([$investorId]);
    $total = 0.0;
    foreach ($stmt->fetchAll() as $row) {
        $total += max(0.0, investor_allocation((int)$row['id'], $investorId) - investor_repaid_share((int)$row['id'], $investorId));
    }
    return $total;
}

function investee_exposure(int $investeeId): float
{
    $stmt = db()->prepare("SELECT COALESCE(SUM(t.capital_deployed - COALESCE(r.repaid,0)),0) AS exposure
        FROM transactions t
        LEFT JOIN (SELECT transaction_id, SUM(amount) AS repaid FROM repayments GROUP BY transaction_id) r ON r.transaction_id = t.id
        WHERE t.investee_id = ? AND t.status != 'closed'");
    $stmt->execute([$investeeId]);
    return (float)$stmt->fetchColumn();
}

/* ============================================================
   ALERTS
   ============================================================ */

function create_alert(int $txId, string $type, string $severity, string $title, string $message): void
{
    $stmt = db()->prepare("SELECT id FROM risk_alerts WHERE transaction_id = ? AND alert_type = ? AND status = 'open' LIMIT 1");
    $stmt->execute([$txId, $type]);
    if ($stmt->fetchColumn()) {
        return;
    }
    $id = insert_row('risk_alerts', [
        'transaction_id' => $txId,
        'alert_type' => $type,
        'severity' => $severity,
        'title' => $title,
        'message' => $message,
        'status' => 'open',
        'detected_at' => date('Y-m-d H:i:s'),
    ]);
    audit('alert.created', 'risk_alert', $id, $title);
}

function resolve_alerts(int $txId, string $type): void
{
    $stmt = db()->prepare("UPDATE risk_alerts SET status = 'resolved', resolved_at = ? WHERE transaction_id = ? AND alert_type = ? AND status = 'open'");
    $stmt->execute([date('Y-m-d H:i:s'), $txId, $type]);
}

function recalculate_transaction_risk(int $txId): void
{
    $tx = get_transaction($txId);
    if (!$tx) return;
    $report = latest_published_report($txId);
    if ($report && $report['verified_procurement_volume'] !== null) {
        $expected = (float)$tx['expected_procurement_volume'];
        $verified = (float)$report['verified_procurement_volume'];
        if ($expected > 0) {
            $shortfall = max(0.0, (($expected - $verified) / $expected) * 100);
            $threshold = (float)$tx['procurement_deviation_threshold'];
            if ($shortfall > $threshold) {
                $severity = $shortfall >= 20 ? 'high' : 'medium';
                create_alert($txId,'procurement_shortfall',$severity,'Procurement shortfall detected',sprintf('%s: verified procurement is %s %s against an expected %s %s — a %s%% shortfall, above the %s%% alert threshold.',$tx['ref'],number_format($verified,2),$tx['commodity_unit'],number_format($expected,2),$tx['commodity_unit'],number_format($shortfall,1),number_format($threshold,1)));
            } else resolve_alerts($txId,'procurement_shortfall');
        }
    }
    // Overdue milestones are surfaced independently of report publication.
    $st = db()->prepare("SELECT id,title,due_date,status FROM milestones WHERE transaction_id=? AND due_date < ? AND status NOT IN ('completed','delayed')");
    $st->execute([$txId,date('Y-m-d')]);
    foreach ($st->fetchAll() as $m) {
        create_alert($txId,'milestone_overdue_' . (int)$m['id'],'high','Milestone overdue: ' . $m['title'],'Milestone due ' . $m['due_date'] . ' has not been marked completed. Confirm current status and record a mitigation plan.');
    }
    // A matured transaction with outstanding principal requires follow-up.
    if (!empty($tx['maturity_date']) && $tx['maturity_date'] < date('Y-m-d') && tx_outstanding($tx) > 0.01 && $tx['status'] !== 'closed') {
        create_alert($txId,'repayment_overdue','high','Investment maturity passed with outstanding principal','The transaction maturity date has passed while principal remains outstanding. Confirm repayment status and document the recovery plan.');
    } else resolve_alerts($txId,'repayment_overdue');
}

function get_alerts_for_user(array $user): array
{
    if ($user['role'] === 'prudent') {
        return db()->query("SELECT a.*, t.ref, t.commodity FROM risk_alerts a JOIN transactions t ON t.id = a.transaction_id ORDER BY a.detected_at DESC")->fetchAll();
    }
    if ($user['role'] === 'investor') {
        $stmt = db()->prepare("SELECT a.*, t.ref, t.commodity FROM risk_alerts a JOIN transactions t ON t.id = a.transaction_id JOIN transaction_investors ti ON ti.transaction_id = t.id WHERE ti.investor_id = ? AND ti.access_status = 'active' ORDER BY a.detected_at DESC");
        $stmt->execute([(int)$user['investor_id']]);
        return $stmt->fetchAll();
    }
    if ($user['role'] === 'investee') {
        $stmt = db()->prepare("SELECT a.*, t.ref, t.commodity FROM risk_alerts a JOIN transactions t ON t.id = a.transaction_id WHERE t.investee_id = ? ORDER BY a.detected_at DESC");
        $stmt->execute([(int)$user['investee_id']]);
        return $stmt->fetchAll();
    }
    return [];
}

function alerts_for_transaction(int $txId): array
{
    $stmt = db()->prepare("SELECT * FROM risk_alerts WHERE transaction_id = ? ORDER BY detected_at DESC");
    $stmt->execute([$txId]);
    return $stmt->fetchAll();
}

/* ============================================================
   REPORTS / EVIDENCE / RECOMMENDATIONS / MILESTONES
   ============================================================ */

function report_history_add(int $reportId, string $action, string $note, ?int $userId = null): void
{
    insert_row('report_history', [
        'report_id' => $reportId,
        'action' => $action,
        'note' => $note,
        'user_id' => $userId,
        'created_at' => date('Y-m-d H:i:s'),
    ]);
}

function report_history_for(int $reportId): array
{
    $stmt = db()->prepare("SELECT h.*, u.name AS user_name FROM report_history h LEFT JOIN users u ON u.id = h.user_id WHERE h.report_id = ? ORDER BY h.created_at ASC, h.id ASC");
    $stmt->execute([$reportId]);
    return $stmt->fetchAll();
}

function reports_for_transaction(int $txId, bool $includeDrafts = true): array
{
    $sql = "SELECT r.*, u.name AS created_by_name FROM monitoring_reports r LEFT JOIN users u ON u.id = r.created_by WHERE r.transaction_id = ?";
    if (!$includeDrafts) {
        $sql .= " AND r.status = 'published'";
    }
    $sql .= " ORDER BY r.created_at DESC, r.id DESC";
    $stmt = db()->prepare($sql);
    $stmt->execute([$txId]);
    return $stmt->fetchAll();
}

function evidence_for_transaction(int $txId, bool $publishedOnly = false): array
{
    $sql = "SELECT e.*, r.title AS report_title, r.status AS report_status FROM evidence e LEFT JOIN monitoring_reports r ON r.id = e.report_id WHERE e.transaction_id = ?";
    if ($publishedOnly) {
        $sql .= " AND r.status = 'published'";
    }
    $sql .= " ORDER BY e.uploaded_at DESC";
    $stmt = db()->prepare($sql);
    $stmt->execute([$txId]);
    return $stmt->fetchAll();
}

function evidence_for_report(int $reportId): array
{
    $stmt = db()->prepare("SELECT * FROM evidence WHERE report_id = ? ORDER BY uploaded_at DESC");
    $stmt->execute([$reportId]);
    return $stmt->fetchAll();
}

function get_evidence(int $id): ?array
{
    $stmt = db()->prepare("SELECT * FROM evidence WHERE id = ?");
    $stmt->execute([$id]);
    $row = $stmt->fetch();
    return $row ?: null;
}

function recommendations_for_transaction(int $txId): array
{
    $stmt = db()->prepare("SELECT * FROM recommendations WHERE transaction_id = ? ORDER BY created_at DESC");
    $stmt->execute([$txId]);
    return $stmt->fetchAll();
}

function repayments_for_transaction(int $txId): array
{
    $stmt = db()->prepare("SELECT * FROM repayments WHERE transaction_id = ? ORDER BY repayment_date DESC, id DESC");
    $stmt->execute([$txId]);
    return $stmt->fetchAll();
}

function milestones_for_transaction(int $txId): array
{
    $stmt = db()->prepare("SELECT * FROM milestones WHERE transaction_id = ? ORDER BY due_date ASC, id ASC");
    $stmt->execute([$txId]);
    return $stmt->fetchAll();
}

function upload_evidence_files(?array $files, int $txId, int $reportId): void
{
    if (!$files || !isset($files['name'])) {
        return;
    }
    $names = (array)$files['name'];
    $tmps = (array)$files['tmp_name'];
    $errors = (array)($files['error'] ?? []);
    $sizes = (array)($files['size'] ?? []);
    $allowed = [
        'application/pdf' => 'pdf',
        'image/jpeg' => 'jpg',
        'image/png' => 'png',
        'image/webp' => 'webp',
        'text/plain' => 'txt',
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document' => 'docx',
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' => 'xlsx',
    ];
    $user = current_user();
    for ($i = 0; $i < count($names); $i++) {
        $err = (int)($errors[$i] ?? UPLOAD_ERR_NO_FILE);
        if ($err !== UPLOAD_ERR_OK) {
            continue;
        }
        $tmp = (string)($tmps[$i] ?? '');
        if ($tmp === '' || !is_file($tmp)) {
            continue;
        }
        $size = (int)($sizes[$i] ?? 0);
        if ($size <= 0 || $size > 8 * 1024 * 1024) {
            flash('Evidence file skipped: maximum size is 8 MB.', 'warn');
            continue;
        }
        $mime = '';
        if (function_exists('finfo_open')) {
            $finfo = finfo_open(FILEINFO_MIME_TYPE);
            if ($finfo) {
                $mime = (string)finfo_file($finfo, $tmp);
                finfo_close($finfo);
            }
        }
        if ($mime === '' && function_exists('mime_content_type')) {
            $mime = (string)mime_content_type($tmp);
        }
        if (!isset($allowed[$mime])) {
            flash('Evidence file skipped: unsupported file type.', 'warn');
            continue;
        }
        $ext = $allowed[$mime];
        $stored = bin2hex(random_bytes(12)) . '.' . $ext;
        $dest = upload_dir() . '/' . $stored;
        if (!@move_uploaded_file($tmp, $dest)) {
            flash('Evidence file could not be stored on the server.', 'warn');
            continue;
        }
        $original = basename((string)($names[$i] ?? ('evidence.' . $ext)));
        insert_row('evidence', [
            'transaction_id' => $txId,
            'report_id' => $reportId,
            'file_name' => $original,
            'file_path' => $dest,
            'mime_type' => $mime,
            'caption' => 'Uploaded with monitoring report',
            'uploaded_by' => $user['id'] ?? null,
            'uploaded_at' => date('Y-m-d H:i:s'),
        ]);
        audit('evidence.uploaded', 'evidence', (int)db()->lastInsertId(), $original);
    }
}

/* ============================================================
   MARKET DATA
   ============================================================ */

function normalize_commodity(string $name): string
{
    return strtolower(trim(preg_replace('/\s+/', ' ', $name)));
}

function commodity_definitions(): array
{
    return [
        'sesame' => [
            'symbol' => null, 'source' => 'Simulated benchmark — no supported live feed',
            'is_simulated' => 1, 'base_price' => 1200, 'currency' => 'USD',
            'unit' => 'metric tonne',
            'note' => 'No sesame price series is documented by the configured providers; this benchmark remains simulated.',
        ],
        'soybeans' => [
            'symbol' => 'ZS=F', 'source' => 'Yahoo Finance public chart endpoint',
            'is_simulated' => 0, 'base_price' => 1200, 'currency' => 'USD cents',
            'unit' => 'bushel', 'note' => 'CBOT soybean futures; not an Alpha Vantage commodity series.',
        ],
        'lithium' => [
            'symbol' => 'LC', 'metal_symbol' => 'LC', 'source' => 'MetalCharts API',
            'is_simulated' => 0, 'base_price' => 15000, 'currency' => 'USD',
            'unit' => 'metric tonne', 'note' => 'MetalCharts lithium carbonate spot benchmark.',
        ],
        'gold' => [
            'symbol' => 'GC=F', 'metal_symbol' => 'XAU', 'source' => 'MetalCharts API',
            'is_simulated' => 0, 'base_price' => 2300, 'currency' => 'USD',
            'unit' => 'troy ounce', 'note' => 'MetalCharts gold spot benchmark; Yahoo Finance futures fallback.',
        ],
        'silver' => [
            'symbol' => 'SI=F', 'metal_symbol' => 'XAG', 'source' => 'MetalCharts API',
            'is_simulated' => 0, 'base_price' => 28, 'currency' => 'USD',
            'unit' => 'troy ounce', 'note' => 'MetalCharts silver spot benchmark; Yahoo Finance futures fallback.',
        ],
        'platinum' => [
            'symbol' => 'PL=F', 'metal_symbol' => 'XPT', 'source' => 'MetalCharts API',
            'is_simulated' => 0, 'base_price' => 950, 'currency' => 'USD',
            'unit' => 'troy ounce', 'note' => 'MetalCharts platinum spot benchmark.',
        ],
        'palladium' => [
            'symbol' => 'PA=F', 'metal_symbol' => 'XPD', 'source' => 'MetalCharts API',
            'is_simulated' => 0, 'base_price' => 1000, 'currency' => 'USD',
            'unit' => 'troy ounce', 'note' => 'MetalCharts palladium spot benchmark.',
        ],
        'copper' => [
            'symbol' => 'HG=F', 'metal_symbol' => 'HG', 'alpha_function' => 'COPPER',
            'source' => 'MetalCharts API', 'is_simulated' => 0, 'base_price' => 4.2,
            'currency' => 'USD', 'unit' => 'pound',
            'note' => 'MetalCharts copper benchmark; Alpha Vantage and Yahoo Finance fallbacks.',
        ],
        'aluminum' => [
            'symbol' => null, 'metal_symbol' => 'ALI', 'alpha_function' => 'ALUMINUM',
            'source' => 'MetalCharts API', 'is_simulated' => 0, 'base_price' => 2500,
            'currency' => 'USD', 'unit' => 'metric tonne', 'note' => 'MetalCharts aluminum benchmark; Alpha Vantage fallback.',
        ],
        'nickel' => [
            'symbol' => null, 'metal_symbol' => 'NI', 'source' => 'MetalCharts API',
            'is_simulated' => 0, 'base_price' => 16000, 'currency' => 'USD',
            'unit' => 'metric tonne', 'note' => 'MetalCharts nickel benchmark.',
        ],
        'zinc' => [
            'symbol' => null, 'metal_symbol' => 'ZN', 'source' => 'MetalCharts API',
            'is_simulated' => 0, 'base_price' => 2700, 'currency' => 'USD',
            'unit' => 'metric tonne', 'note' => 'MetalCharts zinc benchmark.',
        ],
        'lead' => [
            'symbol' => null, 'metal_symbol' => 'PB', 'source' => 'MetalCharts API',
            'is_simulated' => 0, 'base_price' => 2000, 'currency' => 'USD',
            'unit' => 'metric tonne', 'note' => 'MetalCharts lead benchmark.',
        ],
        'cobalt' => [
            'symbol' => null, 'metal_symbol' => 'CO', 'source' => 'MetalCharts API',
            'is_simulated' => 0, 'base_price' => 25000, 'currency' => 'USD',
            'unit' => 'metric tonne', 'note' => 'MetalCharts cobalt benchmark.',
        ],
        'crude oil' => [
            'symbol' => 'CL=F', 'alpha_function' => 'WTI', 'source' => 'Alpha Vantage',
            'is_simulated' => 0, 'base_price' => 75, 'currency' => 'USD',
            'unit' => 'barrel', 'note' => 'WTI monthly benchmark; Yahoo Finance futures fallback.',
        ],
        'brent crude' => [
            'symbol' => 'BZ=F', 'alpha_function' => 'BRENT', 'source' => 'Alpha Vantage',
            'is_simulated' => 0, 'base_price' => 80, 'currency' => 'USD',
            'unit' => 'barrel', 'note' => 'Brent monthly benchmark; Yahoo Finance futures fallback.',
        ],
        'natural gas' => [
            'symbol' => 'NG=F', 'alpha_function' => 'NATURAL_GAS', 'source' => 'Alpha Vantage',
            'is_simulated' => 0, 'base_price' => 3, 'currency' => 'USD',
            'unit' => 'MMBtu', 'note' => 'Henry Hub natural gas monthly series; Yahoo Finance futures fallback.',
        ],
        'corn' => [
            'symbol' => 'ZC=F', 'alpha_function' => 'CORN', 'source' => 'Alpha Vantage',
            'is_simulated' => 0, 'base_price' => 450, 'currency' => 'USD',
            'unit' => 'bushel', 'note' => 'Alpha Vantage global corn monthly series; Yahoo Finance futures fallback.',
        ],
        'wheat' => [
            'symbol' => 'ZW=F', 'alpha_function' => 'WHEAT', 'source' => 'Alpha Vantage',
            'is_simulated' => 0, 'base_price' => 550, 'currency' => 'USD',
            'unit' => 'bushel', 'note' => 'Alpha Vantage global wheat monthly series; Yahoo Finance futures fallback.',
        ],
        'cotton' => [
            'symbol' => 'CT=F', 'alpha_function' => 'COTTON', 'source' => 'Alpha Vantage',
            'is_simulated' => 0, 'base_price' => 75, 'currency' => 'USD',
            'unit' => 'pound', 'note' => 'Alpha Vantage global cotton monthly series; Yahoo Finance futures fallback.',
        ],
        'sugar' => [
            'symbol' => 'SB=F', 'alpha_function' => 'SUGAR', 'source' => 'Alpha Vantage',
            'is_simulated' => 0, 'base_price' => 20, 'currency' => 'USD',
            'unit' => 'pound', 'note' => 'Alpha Vantage global sugar monthly series; Yahoo Finance futures fallback.',
        ],
        'coffee' => [
            'symbol' => 'KC=F', 'alpha_function' => 'COFFEE', 'source' => 'Alpha Vantage',
            'is_simulated' => 0, 'base_price' => 200, 'currency' => 'USD',
            'unit' => 'pound', 'note' => 'Alpha Vantage global coffee monthly series; Yahoo Finance futures fallback.',
        ],
    ];
}

function http_get_json(string $url): ?array
{
    $raw = null;
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_TIMEOUT => 10,
            CURLOPT_USERAGENT => 'PrudentMonitoring/1.0',
            CURLOPT_HTTPHEADER => ['Accept: application/json'],
        ]);
        $raw = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($raw === false || $code >= 400) {
            return null;
        }
    } else {
        $ctx = stream_context_create([
            'http' => [
                'timeout' => 10,
                'header' => "Accept: application/json\r\nUser-Agent: PrudentMonitoring/1.0\r\n",
            ],
        ]);
        $raw = @file_get_contents($url, false, $ctx);
        if ($raw === false) {
            return null;
        }
    }
    $data = json_decode($raw, true);
    return is_array($data) ? $data : null;
}

function app_config(string $name, string $default = ''): string
{
    $value = getenv($name);
    if ($value !== false && trim((string)$value) !== '') {
        return trim((string)$value);
    }

    // Assessment-only fallback credentials. Move these back to .env
    // and rotate them before any public or production deployment.
    $embeddedCredentials = [
        'METALCHARTS_API_KEY' => 'mc_live_016527a29b7e3a626723233709dd0a56bcd5db3e7020aa14497b02db5704e36c',
        'ALPHA_VANTAGE_API_KEY' => '3JXNHMJKFLHLQMEO',
    ];

    return $embeddedCredentials[$name] ?? $default;
}

function http_request_json(string $url, array $headers = [], int $timeout = 10): ?array
{
    if (!function_exists('curl_init')) {
        return null;
    }
    $ch = curl_init($url);
    if ($ch === false) {
        return null;
    }
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_CONNECTTIMEOUT => 5,
        CURLOPT_TIMEOUT => max(5, min(20, $timeout)),
        CURLOPT_HTTPHEADER => array_merge(['Accept: application/json'], $headers),
        CURLOPT_USERAGENT => 'PrudentMonitoring/1.1',
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
    ]);
    $raw = curl_exec($ch);
    $status = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    if (!is_string($raw) || $raw === '' || $status < 200 || $status >= 300) {
        return null;
    }
    $decoded = json_decode($raw, true);
    return is_array($decoded) && json_last_error() === JSON_ERROR_NONE ? $decoded : null;
}

/** Normalise a provider quote to the internal market-price contract. */
function normalise_market_quote(
    string $commodity,
    $price,
    string $currency,
    string $unit,
    string $source,
    ?string $url,
    ?string $observedAt = null,
    array $history = []
): ?array {
    if (!is_numeric($price) || (float)$price <= 0) {
        return null;
    }
    return [
        'commodity' => normalize_commodity($commodity),
        'price' => (float)$price,
        'currency' => $currency !== '' ? $currency : 'USD',
        'unit' => $unit !== '' ? $unit : 'market unit',
        'source' => $source,
        'url' => $url,
        'observed_at' => $observedAt,
        'history' => $history,
        'is_simulated' => 0,
    ];
}

function fetch_metalcharts_price(string $commodity, array $def): ?array
{
    $apiKey = app_config('METALCHARTS_API_KEY');
    $symbol = (string)($def['metal_symbol'] ?? ($commodity === 'lithium' ? 'LC' : ''));
    if ($apiKey === '' || $symbol === '') {
        return null;
    }
    static $requestAttempted = false;
    static $allQuotesResponse = null;
    $url = 'https://api.metalcharts.org/v1/prices/?symbols=XAU,XAG,XPT,XPD,HG,ALI,NI,ZN,PB,CO,LC';
    if (!$requestAttempted) {
        $requestAttempted = true;
        $allQuotesResponse = http_request_json($url, ['Authorization: Bearer ' . $apiKey], 10);
    }
    $json = $allQuotesResponse;
    if (!$json || empty($json['success']) || !isset($json['data'][$symbol]) || !is_array($json['data'][$symbol])) {
        return null;
    }
    $quote = $json['data'][$symbol];
    return normalise_market_quote(
        $commodity,
        $quote['price'] ?? null,
        (string)($quote['currency'] ?? $json['currency'] ?? 'USD'),
        (string)($quote['unit'] ?? ($commodity === 'lithium' ? 'metric tonne' : 'market unit')),
        'MetalCharts',
        $url,
        isset($quote['timestamp']) ? (string)$quote['timestamp'] : (isset($json['timestamp']) ? (string)$json['timestamp'] : null)
    );
}

function normalise_alpha_vantage_response(string $commodity, array $json, string $function): ?array
{
    // Alpha Vantage commodity endpoints return a dated series object. Identify
    // the series by its actual response key rather than assuming one key name.
    if (isset($json['Error Message']) || isset($json['Note']) || isset($json['Information'])) {
        return null;
    }
    $series = null;
    foreach ($json as $key => $value) {
        if (is_array($value) && $value !== [] && preg_match('/^(data|monthly|weekly|daily)/i', (string)$key)) {
            $series = $value;
            break;
        }
    }
    if (!$series) {
        return null;
    }
    $rows = [];
    foreach ($series as $date => $row) {
        if (!is_array($row)) {
            continue;
        }
        $candidate = null;
        foreach (['value', 'price', '4. close', 'close'] as $field) {
            if (isset($row[$field]) && is_numeric($row[$field])) {
                $candidate = (float)$row[$field];
                break;
            }
        }
        if ($candidate === null && count($row) === 1) {
            $only = reset($row);
            if (is_numeric($only)) {
                $candidate = (float)$only;
            }
        }
        if ($candidate !== null && $candidate > 0) {
            $rows[] = ['date' => (string)$date, 'price' => $candidate];
        }
    }
    usort($rows, static fn($a, $b) => strcmp($b['date'], $a['date']));
    if (!$rows) {
        return null;
    }
    $latest = $rows[0];
    $history = [];
    foreach (array_reverse(array_slice($rows, 0, 30)) as $row) {
        $ts = strtotime($row['date']);
        if ($ts !== false) {
            $history[] = ['t' => $ts, 'c' => $row['price']];
        }
    }
    $unitMap = [
        'WHEAT' => 'bushel', 'CORN' => 'bushel', 'COPPER' => 'pound',
        'WTI' => 'barrel', 'BRENT' => 'barrel', 'NATURAL_GAS' => 'MMBtu',
        'ALUMINUM' => 'metric tonne', 'COTTON' => 'pound',
        'SUGAR' => 'pound', 'COFFEE' => 'pound',
    ];
    return normalise_market_quote(
        $commodity,
        $latest['price'],
        'USD',
        $unitMap[$function] ?? 'provider unit',
        'Alpha Vantage (' . $function . ', monthly series)',
        'https://www.alphavantage.co/documentation/',
        $latest['date'],
        $history
    );
}

function fetch_alpha_vantage_price(string $commodity, array $def): ?array
{
    $apiKey = app_config('ALPHA_VANTAGE_API_KEY');
    $function = (string)($def['alpha_function'] ?? '');
    if ($apiKey === '' || $function === '') {
        return null;
    }
    $url = 'https://www.alphavantage.co/query?' . http_build_query([
        'function' => $function,
        'interval' => 'monthly',
        'apikey' => $apiKey,
    ]);
    $json = http_request_json($url, [], 12);
    return $json ? normalise_alpha_vantage_response($commodity, $json, $function) : null;
}

function persist_market_quote(array $quote, ?array $existing, ?string $fallbackSymbol = null): ?array
{
    $price = (float)$quote['price'];
    $previous = $existing && (float)$existing['price'] > 0 ? (float)$existing['price'] : $price;
    $change = $previous > 0 ? (($price - $previous) / $previous) * 100 : 0;
    $now = date('Y-m-d H:i:s');
    $upsertSql = "INSERT INTO market_prices
        (commodity, symbol, price, currency, unit, source, source_url, is_simulated, fetched_at, previous_price, change_pct, history_json, observed_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)";
    if (db_driver() === 'mysql') {
        $upsertSql .= " ON DUPLICATE KEY UPDATE
            symbol=VALUES(symbol), price=VALUES(price), currency=VALUES(currency),
            unit=VALUES(unit), source=VALUES(source), source_url=VALUES(source_url),
            is_simulated=VALUES(is_simulated), fetched_at=VALUES(fetched_at),
            previous_price=VALUES(previous_price), change_pct=VALUES(change_pct),
            history_json=VALUES(history_json), observed_at=VALUES(observed_at)";
    } else {
        $upsertSql .= " ON CONFLICT(commodity) DO UPDATE SET
            symbol=excluded.symbol, price=excluded.price, currency=excluded.currency,
            unit=excluded.unit, source=excluded.source, source_url=excluded.source_url,
            is_simulated=excluded.is_simulated, fetched_at=excluded.fetched_at,
            previous_price=excluded.previous_price, change_pct=excluded.change_pct,
            history_json=excluded.history_json, observed_at=excluded.observed_at";
    }
    $stmt = db()->prepare($upsertSql);
    $stmt->execute([
        $quote['commodity'], $fallbackSymbol, $price, $quote['currency'], $quote['unit'],
        $quote['source'], $quote['url'], (int)$quote['is_simulated'], $now, $previous,
        $change, json_encode($quote['history'] ?? [], JSON_UNESCAPED_SLASHES),
        $quote['observed_at'] ?? null,
    ]);
    return get_market_price($quote['commodity']);
}

function fetch_yahoo_chart(string $symbol): ?array
{
    $url = 'https://query1.finance.yahoo.com/v8/finance/chart/' . rawurlencode($symbol) . '?range=1mo&interval=1d';
    $json = http_get_json($url);
    if (!$json || !isset($json['chart']['result'][0])) {
        return null;
    }
    $result = $json['chart']['result'][0];
    $meta = $result['meta'] ?? [];
    $price = (float)($meta['regularMarketPrice'] ?? 0);
    if ($price <= 0) {
        return null;
    }
    $currency = (string)($meta['currency'] ?? 'USD');
    $unitMap = [
        'ZS=F' => 'bushel',
        'ZC=F' => 'bushel',
        'ZW=F' => 'bushel',
        'GC=F' => 'troy ounce',
        'SI=F' => 'troy ounce',
        'HG=F' => 'pound',
        'CL=F' => 'barrel',
    ];
    $unit = $unitMap[$symbol] ?? 'futures unit';
    if ($currency === 'USX') {
        $currency = 'USD cents';
    }
    $history = [];
    $timestamps = $result['timestamp'] ?? [];
    $closes = $result['indicators']['quote'][0]['close'] ?? [];
    foreach ($timestamps as $i => $ts) {
        $close = $closes[$i] ?? null;
        if ($close !== null) {
            $history[] = ['t' => (int)$ts, 'c' => (float)$close];
        }
    }
    $history = array_slice($history, -30);
    return [
        'price' => $price,
        'currency' => $currency,
        'unit' => $unit,
        'source' => 'Yahoo Finance public chart endpoint',
        'url' => $url,
        'history' => $history,
    ];
}

function simulated_price(array $def): float
{
    $base = (float)($def['base_price'] ?? 1000);
    $day = (int)date('z');
    return round($base * (1 + 0.025 * sin($day / 9)), 2);
}

function simulated_history(array $def): array
{
    $base = (float)($def['base_price'] ?? 1000);
    $day = (int)date('z');
    $history = [];
    for ($i = 29; $i >= 0; $i--) {
        $ts = strtotime("-{$i} days");
        $d = $day - $i;
        $history[] = ['t' => $ts, 'c' => round($base * (1 + 0.025 * sin($d / 9)), 2)];
    }
    return $history;
}

function get_market_price(string $commodity): ?array
{
    $key = normalize_commodity($commodity);
    $stmt = db()->prepare("SELECT * FROM market_prices WHERE commodity = ?");
    $stmt->execute([$key]);
    $row = $stmt->fetch();
    return $row ?: null;
}

function refresh_market_price(string $commodity, bool $force = false): ?array
{
    $key = normalize_commodity($commodity);
    $existing = get_market_price($key);
    // Provider-aware TTLs: AV's commodity history is monthly and has a
    // deliberately long cache to stay within its free-tier request allowance.
    $defs = commodity_definitions();
    $def = $defs[$key] ?? [
        'symbol' => null, 'source' => 'Simulated benchmark — unmapped commodity',
        'is_simulated' => 1, 'base_price' => 1000, 'currency' => 'USD',
        'unit' => 'metric tonne',
    ];
    $configuredTtl = (int)app_config('MARKET_CACHE_TTL', '900');
    $generalTtl = max(300, min(86400, $configuredTtl > 0 ? $configuredTtl : 900));
    $ttl = !empty($def['alpha_function']) ? max(21600, $generalTtl) : $generalTtl;
    $age = $existing && !empty($existing['fetched_at'])
        ? max(0, time() - (int)strtotime((string)$existing['fetched_at']))
        : PHP_INT_MAX;
    // Manual refresh must not bypass Alpha Vantage's long cache. All providers
    // also have a one-minute minimum re-request interval to prevent button spam.
    if ($existing && $age < 60 && !($force && (int)($existing['is_simulated'] ?? 0) === 1)) {
        return $existing;
    }
    if (
        $existing && $age < $ttl &&
        !($force && (int)($existing['is_simulated'] ?? 0) === 1) &&
        (!$force || !empty($def['alpha_function']))
    ) {
        return $existing;
    }

    $live = null;
    // Source priority follows the provider's documented coverage.
    if (!empty($def['metal_symbol']) || $key === 'lithium') {
        $live = fetch_metalcharts_price($key, $def);
    }
    if (!$live && !empty($def['alpha_function'])) {
        $live = fetch_alpha_vantage_price($key, $def);
    }
    if (!$live && !empty($def['symbol'])) {
        $live = fetch_yahoo_chart($def['symbol']);
        if ($live) {
            $live = normalise_market_quote(
                $key, $live['price'], $live['currency'], $live['unit'],
                'Yahoo Finance public chart endpoint', $live['url'], null, $live['history'] ?? []
            );
        }
    }
    if ($live) {
        return persist_market_quote($live, $existing, $def['symbol'] ?? ($def['metal_symbol'] ?? null));
    }

    // Keep the last successful live observation during a provider outage.
    // Only generate a simulation if no usable historical quote exists.
    if ($existing && (float)$existing['price'] > 0) {
        return $existing;
    }

    $simulated = [
        'commodity' => $key,
        'price' => simulated_price($def),
        'currency' => (string)($def['currency'] ?? 'USD'),
        'unit' => (string)($def['unit'] ?? 'metric tonne'),
        'source' => 'Simulated fallback — live provider unavailable or unsupported',
        'url' => null,
        'observed_at' => null,
        'history' => simulated_history($def),
        'is_simulated' => 1,
    ];
    return persist_market_quote($simulated, $existing, $def['symbol'] ?? null);
}

function market_is_stale(?array $quote): bool
{
    if (!$quote || empty($quote['fetched_at'])) {
        return true;
    }
    return strtotime((string)$quote['fetched_at']) < time() - 86400;
}

function market_price_display(array $quote): string
{
    $price = (float)$quote['price'];
    if (str_contains((string)$quote['currency'], 'cents')) {
        return number_format($price, 2) . ' ¢';
    }
    return '$' . number_format($price, 2);
}

function market_change_display(array $quote): string
{
    $change = (float)($quote['change_pct'] ?? 0);
    return ($change >= 0 ? '+' : '') . number_format($change, 2) . '%';
}

function market_change_class(array $quote): string
{
    return ((float)($quote['change_pct'] ?? 0)) >= 0 ? 'change-up' : 'change-down';
}

function render_sparkline(?string $historyJson): string
{
    $history = json_decode((string)$historyJson, true);
    if (!is_array($history) || count($history) < 2) {
        return '<div class="spark-empty">No price history</div>';
    }
    $values = [];
    foreach ($history as $point) {
        if (isset($point['c'])) {
            $values[] = (float)$point['c'];
        }
    }
    if (count($values) < 2) {
        return '<div class="spark-empty">No price history</div>';
    }
    $min = min($values);
    $max = max($values);
    $range = $max - $min;
    if ($range <= 0) {
        $range = 1;
    }
    $w = 180;
    $h = 48;
    $pad = 4;
    $points = [];
    $count = count($values);
    foreach ($values as $i => $v) {
        $x = $pad + ($i / ($count - 1)) * ($w - 2 * $pad);
        $y = $h - $pad - (($v - $min) / $range) * ($h - 2 * $pad);
        $points[] = round($x, 2) . ',' . round($y, 2);
    }
    $poly = implode(' ', $points);
    return '<svg class="sparkline" viewBox="0 0 ' . $w . ' ' . $h . '" preserveAspectRatio="none" aria-hidden="true"><polyline points="' . $poly . '" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
}

/* ============================================================
   UI
   ============================================================ */

function render_css(): void
{
    ?>
    <style>
        :root {
            --beige: #f3eee3;
            --beige-2: #e7decd;
            --beige-3: #d8cdb8;
            --green: #173f35;
            --green-2: #245c4a;
            --green-3: #2f7a5f;
            --mint: #dcebe2;
            --mint-2: #edf5ef;
            --ink: #17231e;
            --muted: #6c7a72;
            --card: rgba(255, 255, 255, 0.72);
            --card-solid: #fffdf8;
            --line: rgba(23, 63, 53, 0.12);
            --danger: #b5453c;
            --danger-bg: #fbe9e6;
            --warn: #a56a1f;
            --warn-bg: #f8eedc;
            --info: #356a7a;
            --info-bg: #e4f0f4;
            --success: #1f6b4d;
            --success-bg: #e1f1e8;
            --shadow: 0 20px 60px rgba(23, 63, 53, 0.10);
            --radius: 24px;
        }
        * { box-sizing: border-box; }
        html { scroll-behavior: smooth; }
        body {
            margin: 0;
            font-family: 'Plus Jakarta Sans', system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
            color: var(--ink);
            background:
                radial-gradient(1100px 600px at 85% -10%, rgba(47, 122, 95, 0.16), transparent 60%),
                radial-gradient(900px 500px at -10% 110%, rgba(200, 169, 106, 0.18), transparent 55%),
                var(--beige);
            min-height: 100vh;
            -webkit-font-smoothing: antialiased;
        }
        a { color: inherit; text-decoration: none; }
        button, input, select, textarea { font: inherit; }
        .mono, .kpi-value, .market-price, .ref, .price { font-family: 'Space Mono', ui-monospace, monospace; }

        .app-shell { display: grid; grid-template-columns: 270px minmax(0, 1fr); min-height: 100vh; }
        .sidebar {
            position: sticky; top: 0; height: 100vh;
            padding: 28px 20px;
            background: linear-gradient(180deg, #143d33 0%, #0d2821 100%);
            color: #f8f4ea;
            display: flex; flex-direction: column; gap: 28px;
            border-right: 1px solid rgba(255,255,255,0.08);
        }
        .brand { display: flex; align-items: center; gap: 12px; padding: 0 6px; }
        .brand-mark {
            width: 42px; height: 42px; border-radius: 14px;
            background: linear-gradient(135deg, #d6c3a0, #f5ead7);
            color: #173f35; display: grid; place-items: center;
            font-family: 'Space Mono', monospace; font-weight: 700; font-size: 18px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.25);
        }
        .brand-name { font-weight: 800; letter-spacing: -0.03em; font-size: 1.05rem; line-height: 1.1; }
        .brand-sub { color: rgba(248,244,234,0.58); font-size: 0.7rem; letter-spacing: 0.12em; text-transform: uppercase; margin-top: 3px; }
        .nav { display: flex; flex-direction: column; gap: 6px; }
        .nav a {
            display: flex; align-items: center; gap: 12px;
            padding: 12px 14px; border-radius: 14px;
            color: rgba(248,244,234,0.72);
            font-weight: 600; font-size: 0.92rem;
            transition: all 0.2s ease;
        }
        .nav a:hover { background: rgba(255,255,255,0.07); color: #fff; transform: translateX(2px); }
        .nav a.active { background: rgba(255,255,255,0.12); color: #fff; box-shadow: inset 0 0 0 1px rgba(255,255,255,0.08); }
        .nav-icon { width: 24px; height: 24px; display: grid; place-items: center; border-radius: 8px; background: rgba(255,255,255,0.08); font-size: 0.82rem; font-family: 'Space Mono', monospace; }
        .sidebar-foot { margin-top: auto; display: flex; flex-direction: column; gap: 14px; }
        .user-card { padding: 14px; border-radius: 18px; background: rgba(255,255,255,0.07); border: 1px solid rgba(255,255,255,0.08); }
        .user-card .name { font-weight: 700; font-size: 0.9rem; }
        .user-card .role { color: rgba(248,244,234,0.58); font-size: 0.74rem; margin-top: 3px; }
        .logout { color: rgba(248,244,234,0.7); font-size: 0.82rem; padding: 10px 14px; border-radius: 12px; border: 1px solid rgba(255,255,255,0.1); text-align: center; }
        .logout:hover { background: rgba(255,255,255,0.08); color: #fff; }

        .main { min-width: 0; padding: 28px 34px 64px; }
        .topbar { display: flex; justify-content: space-between; align-items: flex-start; gap: 20px; margin-bottom: 26px; }
        .eyebrow { font-family: 'Space Mono', monospace; font-size: 0.7rem; letter-spacing: 0.14em; text-transform: uppercase; color: var(--muted); }
        h1 { margin: 6px 0 0; font-size: clamp(1.7rem, 3.2vw, 2.7rem); letter-spacing: -0.055em; line-height: 1.02; }
        h2 { margin: 0 0 16px; font-size: 1.18rem; letter-spacing: -0.03em; }
        h3 { margin: 0 0 10px; font-size: 1rem; letter-spacing: -0.02em; }
        .top-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
        .role-pill { display: inline-flex; align-items: center; gap: 8px; padding: 9px 14px; border-radius: 999px; background: var(--mint); color: var(--green); font-size: 0.78rem; font-weight: 700; border: 1px solid rgba(23,63,53,0.1); }
        .role-pill .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--green-3); }

        .content { display: flex; flex-direction: column; gap: 22px; }
        .card {
            background: var(--card);
            border: 1px solid var(--line);
            border-radius: var(--radius);
            padding: 22px;
            box-shadow: var(--shadow);
            backdrop-filter: blur(14px);
            -webkit-backdrop-filter: blur(14px);
        }
        .card-solid { background: var(--card-solid); }
        .hero-card {
            position: relative; overflow: hidden;
            border-radius: 30px;
            padding: 28px;
            background: linear-gradient(125deg, #173f35 0%, #245c4a 58%, #2f7a5f 100%);
            color: #f8f4ea;
            box-shadow: 0 30px 80px rgba(23,63,53,0.24);
        }
        .hero-card::after { content: ""; position: absolute; right: -80px; top: -100px; width: 340px; height: 340px; border-radius: 50%; background: radial-gradient(circle, rgba(255,255,255,0.16), transparent 65%); pointer-events: none; }
        .hero-card h2 { font-size: clamp(1.4rem, 2.5vw, 2.1rem); letter-spacing: -0.05em; margin-bottom: 10px; }
        .hero-card p { color: rgba(248,244,234,0.78); max-width: 70ch; line-height: 1.65; margin: 0; }
        .hero-actions { margin-top: 20px; display: flex; gap: 10px; flex-wrap: wrap; }

        .kpi-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; }
        .kpi { background: var(--card); border: 1px solid var(--line); border-radius: 22px; padding: 18px; box-shadow: var(--shadow); }
        .kpi-label { font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.11em; color: var(--muted); font-weight: 700; }
        .kpi-value { margin-top: 10px; font-size: clamp(1.15rem, 2vw, 1.55rem); font-weight: 700; letter-spacing: -0.06em; color: var(--green); word-break: break-word; }
        .kpi-sub { margin-top: 7px; color: var(--muted); font-size: 0.78rem; line-height: 1.4; }
        .kpi.danger .kpi-value { color: var(--danger); }

        .grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 18px; }
        .grid-3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 18px; }
        .grid-4 { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; }
        .stack { display: flex; flex-direction: column; gap: 16px; }
        .row { display: flex; align-items: center; justify-content: space-between; gap: 14px; flex-wrap: wrap; }
        .muted { color: var(--muted); }
        .small { font-size: 0.8rem; }
        .tiny { font-size: 0.72rem; }
        .nowrap { white-space: nowrap; }

        .btn {
            display: inline-flex; align-items: center; justify-content: center; gap: 8px;
            padding: 11px 16px; border-radius: 999px; border: 1px solid transparent;
            background: var(--green); color: #fff; font-weight: 700; font-size: 0.83rem;
            cursor: pointer; transition: transform 0.18s ease, box-shadow 0.18s ease, background 0.18s ease;
            text-align: center;
        }
        .btn:hover { transform: translateY(-1px); box-shadow: 0 12px 28px rgba(23,63,53,0.2); background: var(--green-2); }
        .btn:active { transform: translateY(0); }
        .btn.secondary { background: var(--mint); color: var(--green); border-color: rgba(23,63,53,0.1); }
        .btn.secondary:hover { background: #cfe3d6; }
        .btn.ghost { background: transparent; color: var(--green); border-color: rgba(23,63,53,0.18); }
        .btn.ghost:hover { background: rgba(23,63,53,0.05); box-shadow: none; }
        .btn.danger { background: var(--danger); }
        .btn.small { padding: 8px 12px; font-size: 0.76rem; }
        .btn.light { background: #fff8e9; color: var(--green); }
        .btn.light:hover { background: #fff; }
        .btn-block { width: 100%; }
        .btn-row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }

        .badge { display: inline-flex; align-items: center; gap: 5px; padding: 5px 9px; border-radius: 999px; font-size: 0.68rem; font-weight: 800; letter-spacing: 0.03em; white-space: nowrap; border: 1px solid transparent; }
        .badge.success { background: var(--success-bg); color: var(--success); }
        .badge.warn { background: var(--warn-bg); color: var(--warn); }
        .badge.danger { background: var(--danger-bg); color: var(--danger); }
        .badge.info { background: var(--info-bg); color: var(--info); }
        .badge.muted { background: rgba(23,63,53,0.06); color: var(--muted); }

        .flash { padding: 13px 16px; border-radius: 16px; font-size: 0.86rem; font-weight: 600; border: 1px solid transparent; }
        .flash.success { background: var(--success-bg); color: var(--success); border-color: rgba(31,107,77,0.12); }
        .flash.danger { background: var(--danger-bg); color: var(--danger); border-color: rgba(181,69,60,0.12); }
        .flash.warn { background: var(--warn-bg); color: var(--warn); border-color: rgba(165,106,31,0.12); }
        .flash.info { background: var(--info-bg); color: var(--info); border-color: rgba(53,106,122,0.12); }

        .table-wrap { overflow-x: auto; border-radius: 18px; border: 1px solid var(--line); background: rgba(255,255,255,0.44); }
        table { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
        th { text-align: left; padding: 13px 14px; font-size: 0.68rem; letter-spacing: 0.09em; text-transform: uppercase; color: var(--muted); background: rgba(23,63,53,0.035); white-space: nowrap; }
        td { padding: 13px 14px; border-top: 1px solid var(--line); vertical-align: top; }
        tr:hover td { background: rgba(255,255,255,0.34); }
        .table-link { color: var(--green); font-weight: 700; }
        .table-link:hover { text-decoration: underline; }

        .field { display: flex; flex-direction: column; gap: 7px; }
        label { font-size: 0.68rem; text-transform: uppercase; letter-spacing: 0.09em; color: var(--muted); font-weight: 800; }
        input, select, textarea {
            width: 100%; border: 1px solid rgba(23,63,53,0.16); background: rgba(255,255,255,0.8);
            color: var(--ink); border-radius: 14px; padding: 12px 13px; outline: none;
            transition: border-color 0.18s ease, box-shadow 0.18s ease, background 0.18s ease;
        }
        input:focus, select:focus, textarea:focus { border-color: var(--green-3); box-shadow: 0 0 0 4px rgba(47,122,95,0.12); background: #fff; }
        textarea { min-height: 110px; resize: vertical; line-height: 1.55; }
        .form-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; }
        .form-grid .full { grid-column: 1 / -1; }
        .form-actions { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-top: 16px; }
        .help { color: var(--muted); font-size: 0.75rem; line-height: 1.45; }

        .empty { padding: 28px; text-align: center; color: var(--muted); border: 1px dashed rgba(23,63,53,0.2); border-radius: 18px; background: rgba(255,255,255,0.35); }
        .section-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 14px; margin-bottom: 14px; }
        .section-head h2 { margin: 0; }

        .progress { height: 9px; border-radius: 999px; background: rgba(23,63,53,0.08); overflow: hidden; margin-top: 8px; }
        .progress > span { display: block; height: 100%; border-radius: inherit; background: linear-gradient(90deg, var(--green-3), #6fae8e); }
        .progress.danger > span { background: linear-gradient(90deg, #c25a50, #e08a7f); }

        .market-card { border: 1px solid var(--line); border-radius: 20px; padding: 16px; background: rgba(255,255,255,0.56); display: flex; flex-direction: column; gap: 10px; }
        .market-top { display: flex; justify-content: space-between; gap: 10px; align-items: flex-start; }
        .market-name { font-weight: 800; letter-spacing: -0.02em; }
        .market-price { font-size: 1.4rem; font-weight: 700; letter-spacing: -0.06em; color: var(--green); line-height: 1; }
        .market-meta { color: var(--muted); font-size: 0.72rem; line-height: 1.4; }
        .market-foot { display: flex; justify-content: space-between; gap: 12px; align-items: flex-end; }
        .market-foot .side { display: flex; flex-direction: column; gap: 4px; align-items: flex-end; text-align: right; }
        .sparkline { width: 180px; height: 48px; color: var(--green-3); }
        .spark-empty { font-size: 0.7rem; color: var(--muted); }
        .change-up { color: var(--success); font-weight: 800; }
        .change-down { color: var(--danger); font-weight: 800; }
        .sim-note { padding: 8px 10px; border-radius: 12px; background: var(--warn-bg); color: var(--warn); font-size: 0.72rem; font-weight: 700; line-height: 1.4; }

        .timeline { display: flex; flex-direction: column; gap: 12px; }
        .timeline-item { display: flex; gap: 12px; }
        .timeline-dot { width: 10px; height: 10px; border-radius: 50%; background: var(--green-3); margin-top: 5px; flex: 0 0 auto; box-shadow: 0 0 0 4px rgba(47,122,95,0.1); }
        .timeline-body { flex: 1; min-width: 0; }

        .login-shell { min-height: 100vh; display: grid; grid-template-columns: 1.05fr 0.95fr; }
        .login-hero {
            padding: clamp(30px, 6vw, 80px);
            background: linear-gradient(145deg, #143d33 0%, #245c4a 55%, #2f7a5f 100%);
            color: #f8f4ea; display: flex; flex-direction: column; justify-content: space-between; position: relative; overflow: hidden;
        }
        .login-hero::after { content: ""; position: absolute; right: -120px; bottom: -180px; width: 520px; height: 520px; border-radius: 50%; background: radial-gradient(circle, rgba(255,255,255,0.14), transparent 65%); }
        .login-hero .brand { padding: 0; position: relative; z-index: 1; }
        .login-hero h1 { font-size: clamp(2.4rem, 5vw, 4.8rem); letter-spacing: -0.065em; line-height: 0.98; max-width: 12ch; margin: 40px 0 20px; position: relative; z-index: 1; }
        .login-hero p { max-width: 46ch; line-height: 1.7; color: rgba(248,244,234,0.78); position: relative; z-index: 1; }
        .login-hero .footnote { color: rgba(248,244,234,0.5); font-size: 0.76rem; position: relative; z-index: 1; }
        .login-panel { padding: clamp(26px, 5vw, 70px); display: flex; align-items: center; justify-content: center; }
        .login-card { width: min(100%, 430px); background: rgba(255,255,255,0.72); border: 1px solid var(--line); border-radius: 30px; padding: 28px; box-shadow: var(--shadow); backdrop-filter: blur(14px); }
        .login-card h2 { font-size: 1.55rem; letter-spacing: -0.04em; margin-bottom: 6px; }
        .demo-creds { margin-top: 20px; display: grid; gap: 8px; }
        .demo-chip { display: flex; justify-content: space-between; gap: 10px; align-items: center; padding: 9px 11px; border-radius: 12px; background: rgba(23,63,53,0.045); border: 1px solid var(--line); font-size: 0.73rem; cursor: pointer; }
        .demo-chip:hover { background: rgba(23,63,53,0.08); }
        .demo-chip strong { font-family: 'Space Mono', monospace; font-size: 0.68rem; }

        .report-block { padding: 16px; border-radius: 18px; background: rgba(255,255,255,0.5); border: 1px solid var(--line); }
        .report-block + .report-block { margin-top: 12px; }
        .report-block h3 { margin-bottom: 8px; }
        .report-block p { margin: 0; line-height: 1.65; color: #35443d; white-space: pre-wrap; }
        .metric-line { display: flex; justify-content: space-between; gap: 12px; padding: 10px 0; border-bottom: 1px solid var(--line); font-size: 0.86rem; }
        .metric-line:last-child { border-bottom: 0; }
        .metric-line .label { color: var(--muted); }
        .metric-line .value { font-weight: 700; text-align: right; }
        .access-list { display: flex; flex-direction: column; gap: 10px; }
        .access-item { padding: 12px; border-radius: 14px; background: rgba(255,255,255,0.54); border: 1px solid var(--line); display: flex; justify-content: space-between; gap: 12px; align-items: center; flex-wrap: wrap; }

        @media (max-width: 1100px) {
            .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
            .grid-3 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
        }
        @media (max-width: 900px) {
            .app-shell { grid-template-columns: 1fr; }
            .sidebar { position: relative; height: auto; flex-direction: row; flex-wrap: wrap; align-items: center; gap: 14px; padding: 16px; }
            .brand { flex: 1 1 220px; }
            .nav { flex-direction: row; flex-wrap: wrap; order: 3; width: 100%; }
            .nav a { padding: 9px 12px; }
            .sidebar-foot { margin-top: 0; margin-left: auto; flex-direction: row; align-items: center; }
            .user-card { display: none; }
            .logout { padding: 8px 12px; }
            .main { padding: 20px 18px 50px; }
            .grid-2, .grid-3, .grid-4 { grid-template-columns: 1fr; }
            .login-shell { grid-template-columns: 1fr; }
            .login-hero { min-height: 38vh; }
            .login-hero h1 { margin-top: 20px; }
        }
        @media (max-width: 620px) {
            .topbar { flex-direction: column; }
            .kpi-grid { grid-template-columns: 1fr; }
            .form-grid { grid-template-columns: 1fr; }
            .card { padding: 18px; border-radius: 20px; }
            .hero-card { padding: 22px; border-radius: 24px; }
            .market-foot { flex-direction: column; align-items: flex-start; }
            .market-foot .side { align-items: flex-start; text-align: left; }
            .sparkline { width: 100%; max-width: 220px; }
        }
        .product-credit { margin: -12px 2px 20px; color: var(--muted, #778096); font-size: 11px; letter-spacing: .02em; }
        .product-credit span { padding: 0 4px; opacity: .55; }
        .portal-tour-scrim { position: fixed; inset: 0; z-index: 80; background: rgba(12,18,32,.18); }
        .portal-tour { position: fixed; z-index: 82; right: 24px; bottom: 24px; width: min(390px, calc(100vw - 32px)); padding: 20px; border: 1px solid rgba(255,255,255,.12); border-radius: 18px; background: var(--panel, #fff); color: var(--ink, #182033); box-shadow: 0 24px 70px rgba(15,23,42,.24); }
        .portal-tour[hidden], .portal-tour-scrim[hidden] { display: none !important; }
        .portal-tour-head { display:flex; align-items:center; justify-content:space-between; }
        .portal-tour-kicker, .portal-tour-count { font: 700 10px/1.4 'Space Mono', monospace; letter-spacing:.08em; color:var(--muted, #778096); }
        .portal-tour-close { border:0; background:transparent; font-size:25px; line-height:1; color:var(--muted, #778096); cursor:pointer; }
        .portal-tour-progress { height:4px; background:rgba(100,116,139,.16); border-radius:9px; overflow:hidden; margin:14px 0 12px; }
        .portal-tour-progress span { display:block; height:100%; width:0; background:var(--accent, #b38b52); transition:width .2s ease; }
        .portal-tour h3 { margin:7px 0 8px; font-size:18px; letter-spacing:-.03em; }
        .portal-tour p { margin:0; color:var(--muted, #687386); font-size:13px; line-height:1.65; }
        .portal-tour-actions { display:flex; justify-content:space-between; gap:10px; margin-top:18px; }
        .portal-tour-actions button:disabled { opacity:.4; cursor:not-allowed; }
        .portal-tour-skip { display:block; margin:12px auto 0; padding:4px 8px; border:0; background:transparent; color:var(--muted, #778096); font-size:11px; cursor:pointer; }
        .tour-target { position:relative !important; z-index:81 !important; outline:2px solid var(--accent, #b38b52) !important; outline-offset:4px !important; border-radius:10px; }
        @media (max-width:600px) { .portal-tour { right:16px; bottom:16px; } .product-credit { margin-top:-8px; } }
    </style>
    <?php
}

function nav_items(string $role): array
{
    $items = [
        ['dashboard', 'Dashboard', '◈'],
        ['transactions', 'Transactions', '▤'],
        ['prices', 'Market intelligence', '↗'],
        ['alerts', 'Risk alerts', '!'],
    ];
    if ($role === 'prudent') {
        $items[] = ['profiles', 'Party management', '♙'];
        $items[] = ['activity', 'Audit trail', '≡'];
        $items[] = ['tests', 'Self tests', '✓'];
    }
    return $items;
}

function layout_start(string $title, string $active): void
{
    $user = current_user();
    $nav = nav_items($user['role'] ?? 'investor');
    $initials = '';
    if ($user) {
        $parts = preg_split('/\s+/', trim($user['name']));
        foreach (array_slice($parts ?: [], 0, 2) as $p) {
            $initials .= strtoupper(substr($p, 0, 1));
        }
    }
    ?>
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title><?= e($title) ?> · Prudent Monitoring</title>
        <link rel="preconnect" href="https://fonts.googleapis.com">
        <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
        <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=Space+Mono:wght@400;700&display=swap" rel="stylesheet">
        <?php render_css(); ?>
    </head>
    <body>
    <div class="app-shell">
        <aside class="sidebar">
            <div class="brand">
                <div class="brand-mark">P</div>
                <div>
                    <div class="brand-name">Prudent Monitoring</div>
                    <div class="brand-sub">Transaction intelligence</div>
                </div>
            </div>
            <nav class="nav">
                <?php foreach ($nav as [$page, $label, $icon]): ?>
                    <a data-tour="<?= e($page) ?>" class="<?= $active === $page ? 'active' : '' ?>" href="?page=<?= e($page) ?>">
                        <span class="nav-icon"><?= e($icon) ?></span>
                        <span><?= e($label) ?></span>
                    </a>
                <?php endforeach; ?>
            </nav>
            <div class="sidebar-foot">
                <div class="user-card">
                    <div class="name"><?= e($user['name'] ?? '') ?></div>
                    <div class="role"><?= e(role_label($user['role'] ?? '')) ?> · <?= e($initials) ?></div>
                </div>
                <a class="logout" href="?page=logout">Sign out</a>
            </div>
        </aside>
        <main class="main">
            <header class="topbar">
                <div>
                    <div class="eyebrow"><?= e(date('l, d F Y')) ?></div>
                    <h1><?= e($title) ?></h1>
                </div>
                <div class="top-actions">
                    <button type="button" class="btn secondary small" id="portal-guide-open" aria-haspopup="dialog">How to use</button>
                    <span class="role-pill"><span class="dot"></span><?= e(role_label($user['role'] ?? '')) ?></span>
                    <a class="btn secondary small" href="?page=logout" aria-label="Sign out of Prudent Monitoring">Sign out ↗</a>
                </div>
            </header>
            <div class="content">
                <?php render_flashes(); ?>
    <?php
}

function layout_end(): void
{
    ?>
            </div>
        </main>
    </div>
    <div class="portal-tour" id="portal-tour" role="dialog" aria-modal="true" aria-label="Portal usage guide" hidden aria-live="polite">
        <div class="portal-tour-head"><span class="portal-tour-kicker">QUICK PORTAL GUIDE</span><button type="button" id="portal-tour-close" class="portal-tour-close" aria-label="Close guide">×</button></div>
        <div class="portal-tour-progress"><span id="portal-tour-progress-bar"></span></div>
        <div class="portal-tour-count" id="portal-tour-count"></div>
        <h3 id="portal-tour-title"></h3>
        <p id="portal-tour-copy"></p>
        <div class="portal-tour-actions"><button type="button" class="btn secondary small" id="portal-tour-back">Back</button><button type="button" class="btn small" id="portal-tour-next">Next</button></div>
        <button type="button" class="portal-tour-skip" id="portal-tour-skip">Skip guide</button>
    </div>
    <div class="portal-tour-scrim" id="portal-tour-scrim" hidden></div>
    <script>
    (function () {
        var role = <?= json_encode((string)($user['role'] ?? 'investor'), JSON_UNESCAPED_SLASHES) ?>;
        var page = <?= json_encode((string)($_GET['page'] ?? 'dashboard'), JSON_UNESCAPED_SLASHES) ?>;
        var guides = {
            prudent: [
                ['Your operations dashboard', 'Start here for portfolio-wide capital, repayments, outstanding exposure, open risks and recent monitoring activity.', '[data-tour="dashboard"]'],
                ['Transaction register', 'Create and manage transactions, assign the investee and authorised investors, and open each record for its full history.', '[data-tour="transactions"]'],
                ['Monitoring and verification', 'Open a transaction to add milestones, evidence and draft monitoring reports. Submit monitoring reports for review, then verify and publish them after checking the evidence.', '[data-tour="transactions"]'],
                ['Risk and recommendations', 'Review automatically detected deviations, record mitigation recommendations and track their status.', '[data-tour="alerts"]'],
                ['Market intelligence', 'Review commodity benchmarks, source labels and timestamps. Simulated observations are clearly identified.', '[data-tour="prices"]'],
                ['Audit trail', 'Use the audit trail to trace important actions, including monitoring, reporting and repayment events.', '[data-tour="activity"]'],
                ['Self tests', 'Run the built-in checks for seeded exposure calculations, procurement variance and role-based access boundaries.', '[data-tour="tests"]']
            ],
            investor: [
                ['Your portfolio dashboard', 'See only the transactions contractually associated with your investor account, including deployed capital and outstanding exposure.', '[data-tour="dashboard"]'],
                ['Your transaction records', 'Open a transaction to review its milestones, published monitoring reports, repayments and supporting evidence.', '[data-tour="transactions"]'],
                ['Verified information', 'Only reports verified and published by Prudent contribute to the investor-facing verified performance view.', '[data-tour="transactions"]'],
                ['Market intelligence', 'Compare relevant commodity benchmarks and check each quote’s source, currency, unit and update time.', '[data-tour="prices"]'],
                ['Risk alerts', 'Review open risks and recommendations relating only to your authorised investment relationships.', '[data-tour="alerts"]']
            ],
            investee: [
                ['Your business dashboard', 'See transaction records belonging to your business, independently monitored by Prudent.', '[data-tour="dashboard"]'],
                ['Your transactions', 'Open a record to review milestones, verified reports, repayment obligations and supporting evidence.', '[data-tour="transactions"]'],
                ['Investor visibility', 'Review the investors associated with your transactions. Contractual access is managed by Prudent and cannot be removed unilaterally.', '[data-tour="transactions"]'],
                ['Recommendations and risks', 'Review monitoring findings, risk alerts and mitigation recommendations recorded by Prudent.', '[data-tour="alerts"]'],
                ['Market intelligence', 'Use commodity benchmarks as context for the monitored activity, checking whether a quote is live, simulated or stale.', '[data-tour="prices"]']
            ]
        };
        var steps = guides[role] || guides.investor;
        var tour = document.getElementById('portal-tour');
        var scrim = document.getElementById('portal-tour-scrim');
        var index = 0;
        var activeTarget = null;
        var storageKey = 'prudent_portal_guide_v1_' + role;
        var title = document.getElementById('portal-tour-title');
        var copy = document.getElementById('portal-tour-copy');
        var count = document.getElementById('portal-tour-count');
        var bar = document.getElementById('portal-tour-progress-bar');
        function clearTarget() {
            if (activeTarget) activeTarget.classList.remove('tour-target');
            activeTarget = null;
        }
        function closeTour(markDone) {
            clearTarget(); tour.hidden = true; scrim.hidden = true;
            if (markDone) { try { localStorage.setItem(storageKey, '1'); } catch (e) {} }
        }
        function showStep() {
            clearTarget();
            var step = steps[index];
            title.textContent = step[0]; copy.textContent = step[1];
            count.textContent = 'STEP ' + (index + 1) + ' OF ' + steps.length;
            bar.style.width = (((index + 1) / steps.length) * 100) + '%';
            document.getElementById('portal-tour-back').disabled = index === 0;
            document.getElementById('portal-tour-next').textContent = index === steps.length - 1 ? 'Finish' : 'Next';
            var target = document.querySelector(step[2]);
            if (target) {
                activeTarget = target; target.classList.add('tour-target');
                if (index === 0 || target.getBoundingClientRect().bottom > window.innerHeight) {
                    target.scrollIntoView({behavior: 'smooth', block: 'nearest'});
                }
            }
        }
        function startTour() { index = 0; tour.hidden = false; scrim.hidden = false; showStep(); }
        document.getElementById('portal-guide-open').addEventListener('click', startTour);
        document.getElementById('portal-tour-close').addEventListener('click', function () { closeTour(false); });
        document.getElementById('portal-tour-skip').addEventListener('click', function () { closeTour(true); });
        document.getElementById('portal-tour-back').addEventListener('click', function () { if (index > 0) { index--; showStep(); } });
        document.getElementById('portal-tour-next').addEventListener('click', function () { if (index < steps.length - 1) { index++; showStep(); } else { closeTour(true); } });
        scrim.addEventListener('click', function () { closeTour(false); });
        document.addEventListener('keydown', function (event) { if (event.key === 'Escape' && !tour.hidden) closeTour(false); });
        try { if (!localStorage.getItem(storageKey) && page === 'dashboard') window.setTimeout(startTour, 900); } catch (e) {}
    })();
    </script>
    </body>
    </html>
    <?php
}

function render_kpi(string $label, string $value, string $sub = '', string $tone = ''): void
{
    ?>
    <div class="kpi <?= e($tone) ?>">
        <div class="kpi-label"><?= e($label) ?></div>
        <div class="kpi-value"><?= e($value) ?></div>
        <?php if ($sub !== ''): ?><div class="kpi-sub"><?= e($sub) ?></div><?php endif; ?>
    </div>
    <?php
}

function unit_to_kg(string $unit, string $commodity): ?float
{
    $u = strtolower(trim($unit));
    if (in_array($u, ['metric tonne', 'metric tonnes', 'metric ton', 'tonne', 'tonnes', 'mt', 't'], true)) return 1000.0;
    if (in_array($u, ['kg', 'kilogram', 'kilograms'], true)) return 1.0;
    if (in_array($u, ['pound', 'pounds', 'lb', 'lbs'], true)) return 0.45359237;
    if (in_array($u, ['troy ounce', 'troy ounces', 'toz', 'oz'], true)) return 0.0311034768;
    if (in_array($u, ['bushel', 'bushels', 'bu'], true)) {
        // Bushel weight depends on the crop.
        $weights = ['soybeans' => 27.2155, 'wheat' => 27.2155, 'corn' => 25.4012, 'maize' => 25.4012];
        return $weights[normalize_commodity($commodity)] ?? null;
    }
    return null;
}

/** NGN per 1 USD. Returns null when no real rate is available: never guessed. */
function fx_usd_ngn(): ?array
{
    static $memo = false;
    if ($memo !== false) return $memo;

    $manual = (float)app_config('FX_USDNGN', '0');
    if ($manual > 0) return $memo = ['rate' => $manual, 'source' => 'Manual rate (FX_USDNGN)', 'at' => null, 'stale' => false];

    $file = upload_dir() . '/fx_usdngn.json';
    $cache = is_file($file) ? json_decode((string)file_get_contents($file), true) : null;
    if ($cache && time() - (int)$cache['at'] < 43200) return $memo = $cache + ['stale' => false];

    $json = http_request_json('https://open.er-api.com/v6/latest/USD', [], 8);
    $rate = (float)($json['rates']['NGN'] ?? 0);
    if ($rate > 0) {
        $cache = ['rate' => $rate, 'source' => 'ExchangeRate-API (open.er-api.com)', 'at' => time()];
        @file_put_contents($file, json_encode($cache), LOCK_EX);
        return $memo = $cache + ['stale' => false];
    }
    return $memo = ($cache ? $cache + ['stale' => true] : null);
}

/** Restates a market quote as NGN per the transaction's unit. */
function market_price_in_tx_terms(array $quote, array $tx, float $usdNgn): ?float
{
    $from = unit_to_kg((string)$quote['unit'], $tx['commodity']);
    $to = unit_to_kg((string)$tx['commodity_unit'], $tx['commodity']);
    $currency = strtoupper(trim((string)$quote['currency']));
    $price = (float)$quote['price'];
    if ($from === null || $to === null || $price <= 0) return null;
    if (in_array($currency, ['USD CENTS', 'USX'], true)) $price /= 100;
    elseif ($currency !== 'USD' && $currency !== 'NGN') return null;
    if ($currency !== 'NGN') $price *= $usdNgn;
    return $price / $from * $to;
}

function render_market_comparison(array $tx, array $quote): void
{
    // Benchmark-only cards carry no transaction prices.
    if (!isset($tx['procurement_price'], $tx['commodity_unit'])) return;
    $fx = fx_usd_ngn();
    $market = $fx ? market_price_in_tx_terms($quote, $tx, $fx['rate']) : null;
    if ($market === null) {
        echo '<div class="sim-note">Price comparison unavailable: missing exchange rate or unsupported unit/currency.</div>';
        return;
    }
    echo '<div class="metric-line"><span class="label">Market price (converted)</span><span class="value">' . e(money2($market)) . ' / ' . e($tx['commodity_unit']) . '</span></div>';
    foreach (['procurement_price' => 'Market vs procurement', 'projected_selling_price' => 'Market vs projected selling'] as $field => $label) {
        $base = (float)($tx[$field] ?? 0);
        if ($base <= 0) continue;
        $diff = ($market - $base) / $base * 100;
        echo '<div class="metric-line"><span class="label">' . e($label) . '</span><span class="value ' . ($diff < 0 ? 'change-down' : '') . '">' . ($diff > 0 ? '+' : '') . e(pct($diff)) . '</span></div>';
    }
    if ((float)$tx['procurement_price'] > 0 && isset($tx['id'])) {
        $volume = tx_margin($tx)['volume'];
        echo '<div class="metric-line"><span class="label">Margin at market price</span><span class="value">' . e(money(($market - (float)$tx['procurement_price']) * $volume)) . '</span></div>';
    }
    echo '<div class="tiny muted">USD/NGN ' . e(number_format($fx['rate'], 2)) . ' · ' . e($fx['source'])
        . ($fx['at'] ? ' · fetched ' . e(date('d M Y H:i', (int)$fx['at'])) : '')
        . ($fx['stale'] ? ' · STALE' : '')
        . ((int)$quote['is_simulated'] === 1 ? ' · based on a SIMULATED price' : '')
        . '. Indicative benchmark; grade, freight and local premiums are excluded.</div>';
}

function render_market_card(array $tx): void
{
    $quote = refresh_market_price($tx['commodity']);
    if (!$quote) {
        echo '<div class="market-card"><div class="market-name">' . e($tx['commodity']) . '</div><div class="muted small">Market data unavailable.</div></div>';
        return;
    }
    $stale = market_is_stale($quote);
    $isSim = (int)$quote['is_simulated'] === 1;
    ?>
    <div class="market-card">
        <div class="market-top">
            <div>
                <div class="market-name"><?= e($tx['commodity']) ?></div>
                <div class="market-meta"><?= e($quote['unit']) ?> · <?= e($quote['currency']) ?></div>
            </div>
            <span class="badge <?= $isSim ? 'warn' : 'success' ?>"><?= $isSim ? 'Simulated' : 'Live' ?></span>
        </div>
        <div class="market-price"><?= e(market_price_display($quote)) ?></div>
        <div class="market-meta"><?= e($quote['source']) ?></div>
        <div class="market-foot">
            <?= render_sparkline($quote['history_json'] ?? null) ?>
            <div class="side">
                <span class="<?= e(market_change_class($quote)) ?>"><?= e(market_change_display($quote)) ?></span>
                <span class="tiny muted">Fetched <?= e(format_datetime($quote['fetched_at'] ?? null)) ?></span>
                <?php if (!empty($quote['observed_at'])): ?><span class="tiny muted">Provider observation <?= e((string)$quote['observed_at']) ?></span><?php endif; ?>
                <?php if ($stale): ?><span class="badge warn">Stale</span><?php endif; ?>
            </div>
        </div>
        <?php if ($isSim): ?>
            <div class="sim-note">Simulated benchmark — not a live market quote.</div>
        <?php endif; ?>
        <?php render_market_comparison($tx, $quote); ?>
    </div>
    <?php
}

/* ============================================================
   PAGE RENDERERS
   ============================================================ */

function page_login(): void
{
    if (current_user()) {
        redirect('dashboard');
    }
    ?>
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Sign in · Prudent Monitoring</title>
        <link rel="preconnect" href="https://fonts.googleapis.com">
        <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
        <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=Space+Mono:wght@400;700&display=swap" rel="stylesheet">
        <?php render_css(); ?>
    </head>
    <body>
    <div class="login-shell">
        <section class="login-hero">
            <div class="brand">
                <div class="brand-mark">P</div>
                <div>
                    <div class="brand-name">Prudent Monitoring</div>
                    <div class="brand-sub">Transaction intelligence</div>
                </div>
            </div>
            <div>
                <h1>Capital, verified.</h1>
                <p>Independent transaction monitoring and portfolio intelligence for investors, investees and the Prudent team.</p>
            </div>
            <div class="footnote">Fictional assessment environment · Ark Capital</div>
        </section>
        <section class="login-panel">
            <div class="login-card">
                <div class="eyebrow">Secure access</div>
                <h2>Welcome back</h2>
                <p class="help">Sign in to the portal assigned to your role.</p>
                <?php render_flashes(); ?>
                <form method="post" class="stack" style="margin-top:18px">
                    <input type="hidden" name="action" value="login">
                    <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
                    <div class="field">
                        <label>Email</label>
                        <input type="email" name="email" id="login-email" required autocomplete="username" placeholder="you@example.test">
                    </div>
                    <div class="field">
                        <label>Password</label>
                        <input type="password" name="password" id="login-password" required autocomplete="current-password" placeholder="••••••••">
                    </div>
                    <button class="btn btn-block" type="submit">Sign in</button>
                </form>
                <div class="demo-creds">
                    <div class="tiny muted">Demo credentials — click to fill</div>
                    <?php
                    $demo = [
                        ['Prudent Management', 'prudent@prudentmonitoring.test', 'Prudent#2026'],
                        ['Investor A', 'investor.a@example.test', 'InvestorA#2026'],
                        ['Investor B', 'investor.b@example.test', 'InvestorB#2026'],
                        ['Alpha Commodities', 'alpha@example.test', 'Alpha#2026'],
                        ['Horizon Trading', 'horizon@example.test', 'Horizon#2026'],
                        ['Meridian Minerals', 'meridian@example.test', 'Meridian#2026'],
                    ];
                    foreach ($demo as [$label, $email, $pass]): ?>
                        <button type="button" class="demo-chip" data-email="<?= e($email) ?>" data-password="<?= e($pass) ?>">
                            <span><?= e($label) ?></span>
                            <strong><?= e($email) ?></strong>
                        </button>
                    <?php endforeach; ?>
                </div>
            </div>
        </section>
    </div>
    <script>
        document.querySelectorAll('.demo-chip').forEach(function (btn) {
            btn.addEventListener('click', function () {
                document.getElementById('login-email').value = btn.dataset.email;
                document.getElementById('login-password').value = btn.dataset.password;
            });
        });
    </script>
    </body>
    </html>
    <?php
}

function page_dashboard(array $user): void
{
    $txs = accessible_transactions($user);
    $totals = portfolio_totals($txs);
    $alerts = get_alerts_for_user($user);
    $openAlerts = array_values(array_filter($alerts, fn($a) => $a['status'] === 'open'));
    $commodities = [];
    foreach ($txs as $tx) {
        $commodities[normalize_commodity($tx['commodity'])] = $tx['commodity'];
    }
    layout_start('Dashboard', 'dashboard');
    ?>
    <section class="hero-card" data-tour="dashboard">
        <div class="eyebrow" style="color:rgba(248,244,234,0.58)">Portfolio intelligence</div>
        <h2><?= $user['role'] === 'investor' ? 'Your monitored exposure, in one view.' : ($user['role'] === 'investee' ? 'Your records, independently verified.' : 'Independent monitoring across the portfolio.') ?></h2>
        <p>
            <?php if ($user['role'] === 'investor'): ?>
                Contractually shared transaction records, verified monitoring output and live risk signals associated with your investments.
            <?php elseif ($user['role'] === 'investee'): ?>
                Records owned by your business, monitored and verified by Prudent. You can see which investors have access, but access remains governed by the investment agreement.
            <?php else: ?>
                Create transactions, conduct monitoring exercises, publish verified reports, record repayments and manage risk across every investee relationship.
            <?php endif; ?>
        </p>
        <div class="hero-actions">
            <a class="btn light" href="?page=transactions">View transactions</a>
            <?php if ($user['role'] === 'prudent'): ?>
                <a class="btn ghost" style="color:#fff;border-color:rgba(255,255,255,0.25)" href="?page=transaction_new">New transaction</a>
            <?php endif; ?>
            <a class="btn ghost" style="color:#fff;border-color:rgba(255,255,255,0.25)" href="?page=prices">Market intelligence</a>
        </div>
    </section>
    <div class="product-credit">Product engineering <span>·</span> Egwuchika Tochukwu</div>

    <div class="kpi-grid">
        <?php
        render_kpi('Capital deployed', money($totals['capital']), $totals['count'] . ' active transaction' . ($totals['count'] === 1 ? '' : 's'));
        render_kpi('Principal repaid', money($totals['repaid']), 'Repayments recorded by Prudent');
        render_kpi('Outstanding exposure', money($totals['outstanding']), $user['role'] === 'investor' ? 'Your contractual exposure' : 'Open principal exposure');
        render_kpi('Open risk alerts', (string)count($openAlerts), count($alerts) . ' total alerts on record', count($openAlerts) > 0 ? 'danger' : '');
        ?>
    </div>

    <div class="grid-2">
        <section class="card">
            <div class="section-head">
                <div>
                    <div class="eyebrow">Portfolio</div>
                    <h2>Transactions</h2>
                </div>
                <a class="btn secondary small" href="?page=transactions">View all</a>
            </div>
            <?php if (!$txs): ?>
                <div class="empty">No transactions are available to this account yet.</div>
            <?php else: ?>
                <div class="table-wrap">
                    <table>
                        <thead><tr><th>Ref</th><th>Commodity</th><th>Outstanding</th><th>Verified</th><th>Status</th></tr></thead>
                        <tbody>
                        <?php foreach (array_slice($txs, 0, 6) as $tx): ?>
                            <?php $verified = tx_verified_volume((int)$tx['id']); $shortfall = tx_shortfall_pct($tx); ?>
                            <tr>
                                <td><a class="table-link ref" href="?page=transaction&id=<?= (int)$tx['id'] ?>"><?= e($tx['ref']) ?></a></td>
                                <td><?= e($tx['commodity']) ?><div class="tiny muted"><?= e($tx['commodity_unit']) ?></div></td>
                                <td class="price"><?= e(money($user['role'] === 'investor' ? max(0, investor_allocation((int)$tx['id'], (int)$user['investor_id']) - investor_repaid_share((int)$tx['id'], (int)$user['investor_id'])) : tx_outstanding($tx))) ?></td>
                                <td>
                                    <?php if ($verified === null): ?>
                                        <span class="badge muted">Pending</span>
                                    <?php else: ?>
                                        <?= e(number_format($verified, 2)) ?> / <?= e(number_format((float)$tx['expected_procurement_volume'], 2)) ?>
                                        <div class="tiny <?= ($shortfall ?? 0) > (float)$tx['procurement_deviation_threshold'] ? 'change-down' : 'muted' ?>"><?= $shortfall === null ? '' : e(pct($shortfall)) . ' shortfall' ?></div>
                                    <?php endif; ?>
                                </td>
                                <td><?= status_badge($tx['status']) ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
        </section>

        <section class="card">
            <div class="section-head">
                <div>
                    <div class="eyebrow">Risk signals</div>
                    <h2>Recent alerts</h2>
                </div>
                <a class="btn secondary small" href="?page=alerts">View all</a>
            </div>
            <?php if (!$alerts): ?>
                <div class="empty">No risk alerts have been generated.</div>
            <?php else: ?>
                <div class="timeline">
                    <?php foreach (array_slice($alerts, 0, 4) as $alert): ?>
                        <div class="timeline-item">
                            <div class="timeline-dot" style="<?= $alert['status'] === 'open' ? 'background:var(--danger);box-shadow:0 0 0 4px rgba(181,69,60,.1)' : '' ?>"></div>
                            <div class="timeline-body">
                                <div class="row" style="gap:8px">
                                    <strong><?= e($alert['title']) ?></strong>
                                    <?= severity_badge($alert['severity']) ?>
                                    <?= status_badge($alert['status']) ?>
                                </div>
                                <div class="small muted" style="margin-top:4px"><?= e($alert['message']) ?></div>
                                <div class="tiny muted" style="margin-top:4px"><?= e($alert['ref'] ?? '') ?> · <?= e(format_datetime($alert['detected_at'])) ?></div>
                            </div>
                        </div>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>
        </section>
    </div>

    <?php
    // A small cross-market watchlist is shown on the dashboard regardless of
    // whether the portfolio currently has exposure to these commodities.
    $marketWatch = [
        'gold' => 'Gold', 'silver' => 'Silver', 'copper' => 'Copper',
        'crude oil' => 'Crude Oil', 'corn' => 'Corn', 'wheat' => 'Wheat',
    ];
    ?>
    <section class="card">
        <div class="section-head">
            <div>
                <div class="eyebrow">Broader market conditions</div>
                <h2>Commodity market watch</h2>
                <div class="help">Benchmarks beyond the commodities currently represented in your transactions. Quotes are informational and may be live, cached, stale or simulated as labelled.</div>
            </div>
            <a class="btn secondary small" href="?page=prices">Explore all commodities</a>
        </div>
        <div class="grid-3">
            <?php foreach ($marketWatch as $key => $label): ?>
                <?php render_market_card(['commodity' => $label]); ?>
            <?php endforeach; ?>
        </div>
    </section>
    <?php
    layout_end();
}

function page_transactions(array $user): void
{
    $txs = accessible_transactions($user);
    $q = trim((string)($_GET['q'] ?? ''));
    if ($q !== '') {
        $txs = array_values(array_filter($txs, function ($tx) use ($q) {
            $haystack = strtolower($tx['ref'] . ' ' . $tx['commodity'] . ' ' . tx_investee((int)$tx['id'])['name'] . ' ' . tx_investor_names((int)$tx['id']));
            return str_contains($haystack, strtolower($q));
        }));
    }
    layout_start('Transactions', 'transactions');
    ?>
    <section class="card">
        <div class="section-head">
            <div>
                <div class="eyebrow">Access-controlled records</div>
                <h2>Transaction register</h2>
            </div>
            <?php if ($user['role'] === 'prudent'): ?>
                <a class="btn" href="?page=transaction_new">New transaction</a>
            <?php endif; ?>
        </div>
        <form method="get" class="row" style="margin-bottom:16px">
            <input type="hidden" name="page" value="transactions">
            <input type="search" name="q" value="<?= e($q) ?>" placeholder="Search ref, commodity or party…" style="max-width:360px">
            <button class="btn secondary small" type="submit">Search</button>
        </form>
        <?php if (!$txs): ?>
            <div class="empty">No transactions match this account or search.</div>
        <?php else: ?>
            <div class="table-wrap">
                <table>
                    <thead>
                    <tr>
                        <th>Ref</th><th>Investee</th><th>Investor(s)</th><th>Commodity</th><th>Capital</th><th>Outstanding</th><th>Verified volume</th><th>Status</th>
                    </tr>
                    </thead>
                    <tbody>
                    <?php foreach ($txs as $tx): ?>
                        <?php
                        $investee = tx_investee((int)$tx['id']);
                        $verified = tx_verified_volume((int)$tx['id']);
                        $shortfall = tx_shortfall_pct($tx);
                        ?>
                        <tr>
                            <td><a class="table-link ref" href="?page=transaction&id=<?= (int)$tx['id'] ?>"><?= e($tx['ref']) ?></a></td>
                            <td><?= e($investee['name'] ?? '—') ?></td>
                            <td><?= e(tx_investor_names((int)$tx['id'])) ?></td>
                            <td><?= e($tx['commodity']) ?><div class="tiny muted"><?= e($tx['commodity_unit']) ?></div></td>
                            <td class="price"><?= e(money($tx['capital_deployed'])) ?></td>
                            <td class="price"><?= e(money(tx_outstanding($tx))) ?></td>
                            <td>
                                <?php if ($verified === null): ?>
                                    <span class="badge muted">Pending verification</span>
                                <?php else: ?>
                                    <?= e(number_format($verified, 2)) ?> / <?= e(number_format((float)$tx['expected_procurement_volume'], 2)) ?>
                                    <?php if ($shortfall !== null): ?><div class="tiny <?= $shortfall > (float)$tx['procurement_deviation_threshold'] ? 'change-down' : 'muted' ?>"><?= e(pct($shortfall)) ?> shortfall</div><?php endif; ?>
                                <?php endif; ?>
                            </td>
                            <td><?= status_badge($tx['status']) ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </section>
    <?php
    layout_end();
}

function page_transaction(array $user): void
{
    $id = (int)($_GET['id'] ?? 0);
    $tx = get_transaction($id);
    if (!$tx || !user_can_access_transaction($user, $tx)) {
        layout_start('Access denied', 'transactions');
        echo '<div class="empty">You do not have access to that transaction record.</div>';
        layout_end();
        return;
    }
    $investee = tx_investee($id);
    $investors = tx_investors($id);
    $verified = tx_verified_volume($id);
    $shortfall = tx_shortfall_pct($tx);
    $margin = tx_margin($tx);
    $outstanding = tx_outstanding($tx);
    $latestReport = latest_published_report($id);
    $isPrudent = $user['role'] === 'prudent';
    $reports = reports_for_transaction($id, $isPrudent);
    $evidence = evidence_for_transaction($id, !$isPrudent);
    $recommendations = recommendations_for_transaction($id);
    $repayments = repayments_for_transaction($id);
    $milestones = milestones_for_transaction($id);
    $alerts = alerts_for_transaction($id);
    layout_start('Transaction ' . $tx['ref'], 'transactions');
    ?>
    <section class="card">
        <div class="row" style="align-items:flex-start">
            <div>
                <div class="eyebrow"><?= e($tx['ref']) ?></div>
                <h2 style="font-size:1.7rem;margin:6px 0 8px"><?= e($tx['commodity']) ?> · <?= e($investee['name'] ?? 'Unknown investee') ?></h2>
                <div class="btn-row">
                    <?= status_badge($tx['status']) ?>
                    <span class="badge info"><?= e(tx_investor_names($id)) ?></span>
                    <span class="badge muted"><?= e($tx['commodity_unit']) ?></span>
                </div>
            </div>
            <div class="btn-row">
                <?php if ($isPrudent): ?>
                    <a class="btn" href="?page=report_edit&transaction_id=<?= $id ?>">New monitoring report</a>
                <?php endif; ?>
                <a class="btn secondary" href="?page=transactions">Back</a>
            </div>
        </div>
    </section>

    <div class="grid-4">
        <?php
        if ($user['role'] === 'investor') {
            $investorShare = investor_allocation($id, (int)$user['investor_id']);
            $investorRepaid = investor_repaid_share($id, (int)$user['investor_id']);
            render_kpi('Your capital allocation', money($investorShare));
            render_kpi('Your allocated repayments', money($investorRepaid));
            render_kpi('Your outstanding exposure', money(max(0, $investorShare - $investorRepaid)));
        } else {
            render_kpi('Capital deployed', money($tx['capital_deployed']));
            render_kpi('Principal repaid', money(tx_repaid($id)));
            render_kpi('Outstanding principal', money($outstanding), '', $outstanding > 0 ? '' : '');
        }
        render_kpi('Verified volume', $verified === null ? 'Pending' : number_format($verified, 2) . ' ' . $tx['commodity_unit'], $verified === null ? 'No published report' : 'Latest published report');
        ?>
    </div>

    <div class="grid-2">
        <section class="card">
            <div class="section-head">
                <div><div class="eyebrow">Commercial terms</div><h2>Transaction details</h2></div>
            </div>
            <div class="metric-line"><span class="label">Investee</span><span class="value"><?= e($investee['name'] ?? '—') ?></span></div>
            <?php if ($user['role'] === 'investor'): ?><div class="metric-line"><span class="label">Total transaction capital</span><span class="value"><?= e(money($tx['capital_deployed'])) ?></span></div><?php endif; ?>
            <div class="metric-line"><span class="label">Investor access</span><span class="value"><?= e(tx_investor_names($id)) ?></span></div>
            <div class="metric-line"><span class="label">Expected procurement</span><span class="value"><?= e(number_format((float)$tx['expected_procurement_volume'], 2)) ?> <?= e($tx['commodity_unit']) ?></span></div>
            <div class="metric-line"><span class="label">Procurement deviation threshold</span><span class="value"><?= e(number_format((float)$tx['procurement_deviation_threshold'], 1)) ?>%</span></div>
            <div class="metric-line"><span class="label">Procurement price</span><span class="value"><?= e(money2($tx['procurement_price'])) ?> / <?= e($tx['commodity_unit']) ?></span></div>
            <div class="metric-line"><span class="label">Projected selling price</span><span class="value"><?= e(money2($tx['projected_selling_price'])) ?> / <?= e($tx['commodity_unit']) ?></span></div>
            <div class="metric-line"><span class="label">Start date</span><span class="value"><?= e(format_date($tx['start_date'])) ?></span></div>
            <div class="metric-line"><span class="label">Maturity date</span><span class="value"><?= e(format_date($tx['maturity_date'])) ?></span></div>
        </section>

        <section class="card">
            <div class="section-head">
                <div><div class="eyebrow">Dynamic calculations</div><h2>Performance snapshot</h2></div>
            </div>
            <div class="metric-line">
                <span class="label">Verified vs expected volume</span>
                <span class="value">
                    <?= $verified === null ? 'Awaiting verification' : e(number_format($verified, 2)) . ' / ' . e(number_format((float)$tx['expected_procurement_volume'], 2)) ?>
                </span>
            </div>
            <?php if ($shortfall !== null): ?>
                <div class="metric-line"><span class="label">Procurement shortfall</span><span class="value <?= $shortfall > (float)$tx['procurement_deviation_threshold'] ? 'change-down' : '' ?>"><?= e(pct($shortfall)) ?></span></div>
                <div class="progress <?= $shortfall > (float)$tx['procurement_deviation_threshold'] ? 'danger' : '' ?>"><span style="width:<?= min(100, max(0, (float)$shortfall)) ?>%"></span></div>
            <?php endif; ?>
            <div class="metric-line"><span class="label">Estimated revenue</span><span class="value"><?= e(money($margin['revenue'])) ?></span></div>
            <div class="metric-line"><span class="label">Estimated procurement cost</span><span class="value"><?= e(money($margin['cost'])) ?></span></div>
            <div class="metric-line"><span class="label">Estimated gross margin</span><span class="value"><?= e(money($margin['margin'])) ?> · <?= e(pct($margin['margin_pct'])) ?></span></div>
            <div class="help" style="margin-top:10px"><?= $margin['based_on_verified'] ? 'Based on the latest verified volume.' : 'Based on expected volume until a monitoring report is published.' ?></div>
        </section>
    </div>

    <div class="grid-2">
        <section class="card">
            <div class="section-head"><div><div class="eyebrow">Market context</div><h2>Commodity price</h2></div></div>
            <?php render_market_card($tx); ?>
            <div class="help" style="margin-top:10px">Market quotes may use different units from the transaction. They are shown for context and are not automatically converted.</div>
        </section>

        <section class="card">
            <div class="section-head"><div><div class="eyebrow">Independent verification</div><h2>Latest published report</h2></div></div>
            <?php if (!$latestReport): ?>
                <div class="empty">No verified monitoring report has been published for this transaction.</div>
            <?php else: ?>
                <div class="report-block">
                    <div class="row"><strong><?= e($latestReport['title']) ?></strong><?= status_badge($latestReport['status']) ?></div>
                    <p style="margin-top:10px"><?= e($latestReport['summary']) ?></p>
                    <div class="tiny muted" style="margin-top:10px">Published <?= e(format_datetime($latestReport['published_at'])) ?> · v<?= (int)$latestReport['version'] ?></div>
                    <div class="btn-row" style="margin-top:12px">
                        <a class="btn secondary small" href="?page=report_view&id=<?= (int)$latestReport['id'] ?>">Open report</a>
                        <?php if ($isPrudent): ?><a class="btn ghost small" href="?page=report_edit&transaction_id=<?= $id ?>&amend=<?= (int)$latestReport['id'] ?>">Create amendment</a><?php endif; ?>
                    </div>
                </div>
            <?php endif; ?>
        </section>
    </div>

    <section class="card">
        <div class="section-head">
            <div><div class="eyebrow">Execution</div><h2>Milestones</h2></div>
        </div>
        <?php if (!$milestones): ?>
            <div class="empty">No milestones recorded.</div>
        <?php else: ?>
            <div class="table-wrap">
                <table>
                    <thead><tr><th>Milestone</th><th>Due</th><th>Target</th><th>Status</th></tr></thead>
                    <tbody>
                    <?php foreach ($milestones as $m): ?>
                        <tr>
                            <td><strong><?= e($m['title']) ?></strong></td>
                            <td><?= e(format_date($m['due_date'])) ?></td>
                            <td><?= $m['target_value'] !== null ? e(number_format((float)$m['target_value'], 2)) . ' ' . e($m['unit'] ?? '') : '—' ?></td>
                            <td><?php if ($isPrudent): ?><form method="post" class="row" style="gap:6px"><input type="hidden" name="action" value="update_milestone"><input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>"><input type="hidden" name="transaction_id" value="<?= $id ?>"><input type="hidden" name="milestone_id" value="<?= (int)$m['id'] ?>"><select name="status" style="min-width:145px;padding:7px"><option value="pending" <?= $m['status']==='pending'?'selected':'' ?>>Pending</option><option value="in_progress" <?= $m['status']==='in_progress'?'selected':'' ?>>In progress</option><option value="completed" <?= $m['status']==='completed'?'selected':'' ?>>Completed</option><option value="delayed" <?= $m['status']==='delayed'?'selected':'' ?>>Delayed</option><option value="at_risk" <?= $m['status']==='at_risk'?'selected':'' ?>>At risk</option></select><button class="btn ghost small" type="submit">Update</button></form><?php else: ?><?= status_badge($m['status']) ?><?php endif; ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
        <?php if ($isPrudent): ?>
            <form method="post" class="form-grid" style="margin-top:16px">
                <input type="hidden" name="action" value="add_milestone">
                <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
                <input type="hidden" name="transaction_id" value="<?= $id ?>">
                <div class="field"><label>Milestone title</label><input name="title" required placeholder="e.g. Complete procurement"></div>
                <div class="field"><label>Due date</label><input type="date" name="due_date" required value="<?= e(date('Y-m-d', strtotime('+14 days'))) ?>"></div>
                <div class="field"><label>Target value</label><input type="number" step="0.01" name="target_value" placeholder="Optional"></div>
                <div class="field"><label>Unit</label><input name="unit" placeholder="metric tonne, NGN, etc."></div>
                <div class="full form-actions"><button class="btn secondary small" type="submit">Add milestone</button></div>
            </form>
        <?php endif; ?>
    </section>

    <section class="card">
        <div class="section-head"><div><div class="eyebrow">Commercial execution</div><h2>Activity register</h2></div></div>
        <?php $activities = transaction_activities($id); ?>
        <?php if (!$activities): ?><div class="empty">No commercial activities have been recorded yet.</div><?php else: ?>
        <div class="table-wrap"><table><thead><tr><th>Date</th><th>Activity</th><th>Description</th><th>Quantity</th><th>Responsible party</th><th>Status</th></tr></thead><tbody>
        <?php foreach ($activities as $a): ?><tr><td><?= e(format_date($a['activity_date'])) ?></td><td><strong><?= e($a['activity_type']) ?></strong></td><td><?= e($a['description']) ?><?php if (!empty($a['evidence_reference'])): ?><div class="tiny muted">Evidence: <?= e($a['evidence_reference']) ?></div><?php endif; ?></td><td><?= $a['quantity'] !== null ? e(number_format((float)$a['quantity'],2)) . ' ' . e($a['unit'] ?? '') : '—' ?></td><td><?= e($a['responsible_party'] ?? '—') ?></td><td><?= status_badge($a['status']) ?></td></tr><?php endforeach; ?>
        </tbody></table></div><?php endif; ?>
        <?php if ($isPrudent): ?><form method="post" class="form-grid" style="margin-top:16px">
          <input type="hidden" name="action" value="add_activity"><input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>"><input type="hidden" name="transaction_id" value="<?= $id ?>">
          <div class="field"><label>Activity type</label><select name="activity_type" required><option value="Procurement">Procurement</option><option value="Transportation">Transportation</option><option value="Warehousing">Warehousing</option><option value="Processing">Processing</option><option value="Sales and distribution">Sales and distribution</option><option value="Inventory reconciliation">Inventory reconciliation</option><option value="Other">Other</option></select></div>
          <div class="field"><label>Activity date</label><input type="date" name="activity_date" value="<?= e(date('Y-m-d')) ?>" required></div>
          <div class="field full"><label>Description / observation</label><textarea name="description" required placeholder="Describe what took place and the monitoring observation..."></textarea></div>
          <div class="field"><label>Quantity</label><input type="number" step="0.01" min="0" name="quantity"></div><div class="field"><label>Unit</label><input name="unit" placeholder="metric tonnes, bags, trips..."></div>
          <div class="field"><label>Responsible party</label><input name="responsible_party"></div><div class="field"><label>Status</label><select name="activity_status"><option value="completed">Completed</option><option value="in_progress">In progress</option><option value="planned">Planned</option><option value="delayed">Delayed</option></select></div>
          <div class="field full"><label>Evidence reference</label><input name="evidence_reference" placeholder="Document ID, inspection note or evidence filename"></div>
          <div class="full form-actions"><button class="btn secondary small" type="submit">Record commercial activity</button></div>
        </form><?php endif; ?>
    </section>

    <section class="card" data-tour="reports">
        <div class="section-head">
            <div><div class="eyebrow">Monitoring record</div><h2>Reports</h2></div>
            <?php if ($isPrudent): ?><a class="btn secondary small" href="?page=report_edit&transaction_id=<?= $id ?>">New report</a><?php endif; ?>
        </div>
        <?php if (!$reports): ?>
            <div class="empty">No monitoring reports yet.</div>
        <?php else: ?>
            <div class="table-wrap">
                <table>
                    <thead><tr><th>Report</th><th>Version</th><th>Status</th><th>Verified volume</th><th>Published</th><th></th></tr></thead>
                    <tbody>
                    <?php foreach ($reports as $r): ?>
                        <tr>
                            <td><strong><?= e($r['title']) ?></strong><?php if ((int)$r['parent_report_id'] > 0): ?><div class="tiny muted">Amendment to report #<?= (int)$r['parent_report_id'] ?></div><?php endif; ?></td>
                            <td>v<?= (int)$r['version'] ?></td>
                            <td><?= status_badge($r['status']) ?><?php if ((int)$r['superseded_by'] > 0): ?> <span class="badge muted">Superseded</span><?php endif; ?></td>
                            <td><?= $r['verified_procurement_volume'] !== null ? e(number_format((float)$r['verified_procurement_volume'], 2)) : '—' ?></td>
                            <td><?= e(format_date($r['published_at'])) ?></td>
                            <td><a class="btn ghost small" href="?page=report_view&id=<?= (int)$r['id'] ?>">View</a></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </section>

    <section class="card">
        <div class="section-head">
            <div><div class="eyebrow">Supporting evidence</div><h2>Evidence</h2></div>
        </div>
        <?php if (!$evidence): ?>
            <div class="empty">No evidence has been uploaded for the reports visible to you.</div>
        <?php else: ?>
            <div class="table-wrap">
                <table>
                    <thead><tr><th>File</th><th>Report</th><th>Caption</th><th>Uploaded</th><th></th></tr></thead>
                    <tbody>
                    <?php foreach ($evidence as $ev): ?>
                        <tr>
                            <td><strong><?= e($ev['file_name']) ?></strong><div class="tiny muted"><?= e($ev['mime_type']) ?></div></td>
                            <td><?= e($ev['report_title'] ?? '—') ?><div><?= status_badge($ev['report_status'] ?? 'draft') ?></div></td>
                            <td><?= e($ev['caption'] ?? '') ?></td>
                            <td><?= e(format_date($ev['uploaded_at'])) ?></td>
                            <td><a class="btn ghost small" href="?page=evidence_file&id=<?= (int)$ev['id'] ?>" target="_blank" rel="noopener">Open</a></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </section>

    <div class="grid-2">
        <section class="card">
            <div class="section-head">
                <div><div class="eyebrow">Mitigation</div><h2>Recommendations</h2></div>
            </div>
            <?php if (!$recommendations): ?>
                <div class="empty">No recommendations recorded.</div>
            <?php else: ?>
                <div class="stack">
                    <?php foreach ($recommendations as $rec): ?>
                        <div class="report-block">
                            <div class="row"><strong><?= e($rec['title']) ?></strong><span><?= priority_badge($rec['priority']) ?> <?= status_badge($rec['status']) ?></span></div>
                            <p style="margin-top:8px"><?= e($rec['action']) ?></p>
                            <div class="tiny muted" style="margin-top:8px">Recorded <?= e(format_datetime($rec['created_at'])) ?></div>
                            <?php if ($isPrudent): ?>
                                <form method="post" class="btn-row" style="margin-top:10px">
                                    <input type="hidden" name="action" value="update_recommendation">
                                    <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
                                    <input type="hidden" name="recommendation_id" value="<?= (int)$rec['id'] ?>">
                                    <input type="hidden" name="transaction_id" value="<?= $id ?>">
                                    <select name="status" style="width:auto;padding:8px 10px;border-radius:999px">
                                        <?php foreach (['open' => 'Open', 'in_progress' => 'In progress', 'done' => 'Done'] as $k => $v): ?>
                                            <option value="<?= $k ?>" <?= $rec['status'] === $k ? 'selected' : '' ?>><?= $v ?></option>
                                        <?php endforeach; ?>
                                    </select>
                                    <button class="btn ghost small" type="submit">Update</button>
                                </form>
                            <?php endif; ?>
                        </div>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>
            <?php if ($isPrudent): ?>
                <form method="post" class="stack" style="margin-top:16px">
                    <input type="hidden" name="action" value="add_recommendation">
                    <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
                    <input type="hidden" name="transaction_id" value="<?= $id ?>">
                    <div class="form-grid">
                        <div class="field"><label>Recommendation title</label><input name="title" required placeholder="e.g. Obtain replacement supply evidence"></div>
                        <div class="field"><label>Priority</label><select name="priority"><option value="high">High</option><option value="medium" selected>Medium</option><option value="low">Low</option></select></div>
                        <div class="field full"><label>Action / mitigation</label><textarea name="action" required placeholder="Describe the recommended mitigation action…"></textarea></div>
                    </div>
                    <div><button class="btn secondary small" type="submit">Add recommendation</button></div>
                </form>
            <?php endif; ?>
        </section>

        <section class="card">
            <div class="section-head">
                <div><div class="eyebrow">Repayment history</div><h2>Principal repayments</h2></div>
            </div>
            <?php if (!$repayments): ?>
                <div class="empty">No principal repayments recorded.</div>
            <?php else: ?>
                <div class="table-wrap">
                    <table>
                        <thead><tr><th>Date</th><th>Amount</th><th>Reference</th><th>Notes</th></tr></thead>
                        <tbody>
                        <?php foreach ($repayments as $r): ?>
                            <tr>
                                <td><?= e(format_date($r['repayment_date'])) ?></td>
                                <td class="price"><?= e(money($r['amount'])) ?></td>
                                <td><?= e($r['reference'] ?? '—') ?></td>
                                <td><?= e($r['notes'] ?? '') ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
            <?php if ($isPrudent): ?>
                <form method="post" class="form-grid" style="margin-top:16px">
                    <input type="hidden" name="action" value="record_repayment">
                    <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
                    <input type="hidden" name="transaction_id" value="<?= $id ?>">
                    <div class="field"><label>Amount (NGN)</label><input type="number" step="0.01" min="0.01" name="amount" required placeholder="e.g. 10000000"></div>
                    <div class="field"><label>Repayment date</label><input type="date" name="repayment_date" required value="<?= e(date('Y-m-d')) ?>"></div>
                    <div class="field"><label>Reference</label><input name="reference" placeholder="Bank reference"></div>
                    <div class="field"><label>Notes</label><input name="notes" placeholder="Optional"></div>
                    <div class="full form-actions"><button class="btn secondary small" type="submit">Record repayment</button></div>
                </form>
                <div class="help" style="margin-top:8px">Outstanding principal cannot be repaid below zero. The dashboard exposure updates immediately.</div>
            <?php endif; ?>
        </section>
    </div>

    <section class="card">
        <div class="section-head">
            <div><div class="eyebrow">Risk register</div><h2>Alerts for this transaction</h2></div>
        </div>
        <?php if (!$alerts): ?>
            <div class="empty">No alerts have been generated for this transaction.</div>
        <?php else: ?>
            <div class="timeline">
                <?php foreach ($alerts as $alert): ?>
                    <div class="timeline-item">
                        <div class="timeline-dot" style="<?= $alert['status'] === 'open' ? 'background:var(--danger)' : '' ?>"></div>
                        <div class="timeline-body">
                            <div class="row" style="gap:8px">
                                <strong><?= e($alert['title']) ?></strong>
                                <?= severity_badge($alert['severity']) ?>
                                <?= status_badge($alert['status']) ?>
                                <?php if ($isPrudent && $alert['status'] === 'open'): ?>
                                    <form method="post" style="margin-left:auto">
                                        <input type="hidden" name="action" value="resolve_alert">
                                        <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
                                        <input type="hidden" name="alert_id" value="<?= (int)$alert['id'] ?>">
                                        <input type="hidden" name="transaction_id" value="<?= $id ?>">
                                        <button class="btn ghost small" type="submit">Resolve</button>
                                    </form>
                                <?php endif; ?>
                            </div>
                            <div class="small muted" style="margin-top:5px"><?= e($alert['message']) ?></div>
                            <div class="tiny muted" style="margin-top:4px">Detected <?= e(format_datetime($alert['detected_at'])) ?><?= $alert['resolved_at'] ? ' · Resolved ' . e(format_datetime($alert['resolved_at'])) : '' ?></div>
                        </div>
                    </div>
                <?php endforeach; ?>
            </div>
        <?php endif; ?>
    </section>

    <?php if ($user['role'] === 'investee'): ?>
        <section class="card">
            <div class="section-head"><div><div class="eyebrow">Contractual access</div><h2>Investors with access</h2></div></div>
            <div class="access-list">
                <?php foreach ($investors as $inv): ?>
                    <div class="access-item">
                        <div><strong><?= e($inv['name']) ?></strong><div class="tiny muted">Contract <?= e($inv['contract_ref'] ?? '—') ?> · granted <?= e(format_date($inv['granted_at'])) ?></div></div>
                        <span class="badge success">Access active</span>
                    </div>
                <?php endforeach; ?>
            </div>
            <div class="help" style="margin-top:12px">Investor access is a contractual condition of the investment and cannot be revoked unilaterally by the investee while the agreement remains in effect.</div>
        </section>
    <?php endif; ?>
    <?php
    layout_end();
}

function page_profiles(array $user): void
{
    require_prudent();
    $investors = get_investors(); $investees = get_investees();
    $editType = (string)($_GET['type'] ?? ''); $editId = (int)($_GET['id'] ?? 0); $edit = null;
    if ($editId > 0 && in_array($editType,['investor','investee'],true)) {
        $table = $editType === 'investor' ? 'investors' : 'investees';
        $st = db()->prepare("SELECT * FROM {$table} WHERE id=?"); $st->execute([$editId]); $edit = $st->fetch() ?: null;
    }
    layout_start('Party management','profiles');
    ?>
    <section class="card">
      <div class="section-head"><div><div class="eyebrow">Prudent management</div><h2><?= $edit ? 'Edit party profile' : 'Create party profile' ?></h2></div><?php if ($edit): ?><a class="btn secondary small" href="?page=profiles">Cancel edit</a><?php endif; ?></div>
      <form method="post" class="form-grid">
        <input type="hidden" name="action" value="save_profile"><input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
        <input type="hidden" name="profile_id" value="<?= (int)($edit['id'] ?? 0) ?>">
        <?php if ($edit): ?><input type="hidden" name="profile_type" value="<?= e($editType) ?>"><div class="field"><label>Party type</label><input value="<?= e(ucfirst($editType)) ?>" disabled></div><?php else: ?><div class="field"><label>Party type</label><select name="profile_type" required><option value="investor">Investor</option><option value="investee">Investee</option></select></div><?php endif; ?>
        <div class="field"><label>Organisation / party name</label><input name="name" required value="<?= e($edit['name'] ?? '') ?>" placeholder="Registered organisation name"></div>
        <div class="field"><label>Contact person</label><input name="contact_name" value="<?= e($edit['contact_name'] ?? '') ?>"></div>
        <div class="field"><label>Sector / business activity (investees)</label><input name="sector" value="<?= e($edit['sector'] ?? '') ?>" placeholder="e.g. Agriculture / Sesame"></div>
        <div class="field"><label>Email</label><input type="email" name="email" value="<?= e($edit['email'] ?? '') ?>"></div>
        <div class="field"><label>Phone</label><input name="phone" value="<?= e($edit['phone'] ?? '') ?>"></div>
        <div class="field"><label>Status</label><select name="status"><option value="active" <?= ($edit['status'] ?? 'active')==='active'?'selected':'' ?>>Active</option><option value="inactive" <?= ($edit['status'] ?? '')==='inactive'?'selected':'' ?>>Inactive</option></select></div>
        <div class="field full"><label>Address</label><input name="address" value="<?= e($edit['address'] ?? '') ?>"></div>
        <div class="field full"><label>Internal notes</label><textarea name="notes"><?= e($edit['notes'] ?? '') ?></textarea></div>
        <div class="field full"><label>Optional portal password</label><input type="password" name="portal_password" minlength="12" autocomplete="new-password" placeholder="Leave blank if no new login is required"><div class="help">If supplied, a linked Investor or Investee login is created using the profile email. Use at least 12 characters and share credentials securely.</div></div>
        <div class="full form-actions"><button class="btn" type="submit"><?= $edit ? 'Save profile changes' : 'Create profile' ?></button></div>
      </form>
    </section>
    <div class="grid-2">
      <?php foreach ([['Investors',$investors,'investor'],['Investees',$investees,'investee']] as [$heading,$rows,$type]): ?>
      <section class="card"><div class="section-head"><div><div class="eyebrow">Party register</div><h2><?= e($heading) ?></h2></div><span class="badge muted"><?= count($rows) ?> records</span></div>
        <?php if (!$rows): ?><div class="empty">No <?= strtolower($heading) ?> have been created.</div><?php else: ?><div class="table-wrap"><table><thead><tr><th>Name</th><th>Contact</th><th>Status</th><th></th></tr></thead><tbody>
        <?php foreach ($rows as $row): ?><tr><td><strong><?= e($row['name']) ?></strong><div class="tiny muted"><?= e($row['email'] ?? '') ?></div></td><td><?= e($row['contact_name'] ?? '—') ?><div class="tiny muted"><?= e($row['phone'] ?? '') ?></div></td><td><?= status_badge($row['status'] ?? 'active') ?></td><td><a class="btn ghost small" href="?page=profiles&type=<?= e($type) ?>&id=<?= (int)$row['id'] ?>">Edit</a></td></tr><?php endforeach; ?>
        </tbody></table></div><?php endif; ?></section>
      <?php endforeach; ?>
    </div>
    <?php layout_end();
}

function page_transaction_new(array $user): void
{
    require_prudent();
    $investees = get_investees();
    $investors = get_investors();
    layout_start('New transaction', 'transactions');
    ?>
    <section class="card">
        <div class="section-head">
            <div><div class="eyebrow">Prudent management</div><h2>Create a transaction record</h2></div>
            <a class="btn secondary small" href="?page=transactions">Cancel</a>
        </div>
        <form method="post" class="form-grid">
            <input type="hidden" name="action" value="create_transaction">
            <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
            <div class="field"><label>Investee</label><select name="investee_id" required><option value="">Select investee</option><?php foreach ($investees as $i): ?><option value="<?= (int)$i['id'] ?>"><?= e($i['name']) ?></option><?php endforeach; ?></select></div>
            <div class="field full"><label>Investor(s)</label><div class="form-grid"><?php foreach ($investors as $i): ?><?php if (($i['status'] ?? 'active') === 'active'): ?><label style="display:flex;align-items:center;gap:9px;padding:10px;border:1px solid var(--line);border-radius:12px;text-transform:none;letter-spacing:0;font-size:.82rem"><input type="checkbox" name="investor_ids[]" value="<?= (int)$i['id'] ?>" style="width:auto"><span><?= e($i['name']) ?></span></label><?php endif; ?><?php endforeach; ?></div><div class="help">Select one or more investors. Capital is allocated equally between selected investors; any rounding remainder is assigned to the final investor.</div></div>
            <div class="field"><label>Commodity</label><input name="commodity" list="commodity-list" required placeholder="e.g. Sesame"><datalist id="commodity-list"><option value="Sesame"><option value="Soybeans"><option value="Lithium"><option value="Gold"><option value="Silver"><option value="Platinum"><option value="Palladium"><option value="Copper"><option value="Aluminum"><option value="Nickel"><option value="Zinc"><option value="Lead"><option value="Cobalt"><option value="Crude Oil"><option value="Brent Crude"><option value="Natural Gas"><option value="Corn"><option value="Wheat"><option value="Cotton"><option value="Sugar"><option value="Coffee"></datalist></div>
            <div class="field"><label>Unit</label><input name="commodity_unit" value="metric tonne" required></div>
            <div class="field"><label>Capital deployed (NGN)</label><input type="number" step="0.01" min="0.01" name="capital_deployed" required placeholder="100000000"></div>
            <div class="field"><label>Expected procurement volume</label><input type="number" step="0.01" min="0.01" name="expected_procurement_volume" required placeholder="100"></div>
            <div class="field"><label>Deviation alert threshold (%)</label><input type="number" step="0.01" min="0" name="procurement_deviation_threshold" value="10"></div>
            <div class="field"><label>Procurement price (NGN per unit)</label><input type="number" step="0.01" min="0" name="procurement_price" placeholder="650000"></div>
            <div class="field"><label>Projected selling price (NGN per unit)</label><input type="number" step="0.01" min="0" name="projected_selling_price" placeholder="900000"></div>
            <div class="field"><label>Contract reference</label><input name="contract_ref" placeholder="e.g. INV-A-ALPHA-2026"></div>
            <div class="field"><label>Start date</label><input type="date" name="start_date" value="<?= e(date('Y-m-d')) ?>"></div>
            <div class="field"><label>Maturity date</label><input type="date" name="maturity_date" value="<?= e(date('Y-m-d', strtotime('+90 days'))) ?>"></div>
            <div class="full form-actions"><button class="btn" type="submit">Create transaction</button><span class="help">The investor will immediately be able to access this record under the contract reference supplied.</span></div>
        </form>
    </section>
    <?php
    layout_end();
}

function page_report_edit(array $user): void
{
    require_prudent();
    $txId = (int)($_GET['transaction_id'] ?? 0);
    $tx = get_transaction($txId);
    if (!$tx) {
        flash('Transaction not found.', 'danger');
        redirect('transactions');
    }
    $report = null;
    $parent = null;
    if (isset($_GET['id'])) {
        $report = get_report((int)$_GET['id']);
        if (!$report || (int)$report['transaction_id'] !== $txId) {
            flash('Report not found.', 'danger');
            redirect('transaction', ['id' => $txId]);
        }
        if ($report['status'] !== 'draft') {
            flash('Published reports are immutable. Create an amendment instead.', 'warn');
            redirect('report_view', ['id' => (int)$report['id']]);
        }
    } elseif (isset($_GET['amend'])) {
        $parent = get_report((int)$_GET['amend']);
        if (!$parent || (int)$parent['transaction_id'] !== $txId || $parent['status'] !== 'published') {
            flash('Only a published report can be amended.', 'danger');
            redirect('transaction', ['id' => $txId]);
        }
    }
    $form = [
        'id' => $report['id'] ?? 0,
        'parent_report_id' => $report['parent_report_id'] ?? ($parent['id'] ?? 0),
        'title' => $report['title'] ?? ($parent ? 'Amendment: ' . $parent['title'] : ''),
        'summary' => $report['summary'] ?? ($parent['summary'] ?? ''),
        'verified_procurement_volume' => $report['verified_procurement_volume'] ?? ($parent['verified_procurement_volume'] ?? ''),
        'market_price_observation' => $report['market_price_observation'] ?? ($parent['market_price_observation'] ?? ''),
        'findings' => $report['findings'] ?? ($parent['findings'] ?? ''),
    ];
    layout_start($report ? 'Edit draft report' : ($parent ? 'Amend report' : 'New monitoring report'), 'transactions');
    ?>
    <section class="card">
        <div class="section-head">
            <div>
                <div class="eyebrow"><?= e($tx['ref']) ?> · <?= e($tx['commodity']) ?></div>
                <h2><?= $report ? 'Edit draft monitoring report' : ($parent ? 'Create amendment draft' : 'New monitoring report') ?></h2>
            </div>
            <a class="btn secondary small" href="?page=transaction&id=<?= $txId ?>">Back to transaction</a>
        </div>
        <?php if ($parent): ?>
            <div class="sim-note" style="background:var(--info-bg);color:var(--info)">This will create a new draft version. The existing published report remains authoritative until the amendment is verified and published.</div>
        <?php endif; ?>
        <form method="post" enctype="multipart/form-data" class="stack" style="margin-top:18px">
            <input type="hidden" name="action" value="save_report">
            <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
            <input type="hidden" name="transaction_id" value="<?= $txId ?>">
            <input type="hidden" name="report_id" value="<?= (int)$form['id'] ?>">
            <input type="hidden" name="parent_report_id" value="<?= (int)$form['parent_report_id'] ?>">
            <div class="form-grid">
                <div class="field full"><label>Report title</label><input name="title" value="<?= e($form['title']) ?>" placeholder="e.g. Procurement verification — March monitoring visit"></div>
                <div class="field"><label>Verified procurement volume (<?= e($tx['commodity_unit']) ?>)</label><input type="number" step="0.01" min="0" name="verified_procurement_volume" value="<?= e((string)$form['verified_procurement_volume']) ?>" placeholder="80"></div>
                <div class="field"><label>Market price observation (NGN per unit)</label><input type="number" step="0.01" min="0" name="market_price_observation" value="<?= e((string)$form['market_price_observation']) ?>" placeholder="850000"></div>
                <div class="field full"><label>Summary</label><textarea name="summary" required placeholder="Summarise the monitoring exercise…"><?= e($form['summary']) ?></textarea></div>
                <div class="field full"><label>Findings</label><textarea name="findings" placeholder="Record observations, reconciliation results, exceptions and evidence references…"><?= e($form['findings']) ?></textarea></div>
                <div class="field full"><label>Supporting evidence (optional, multiple files, max 8 MB each)</label><input type="file" name="evidence[]" multiple accept=".pdf,.jpg,.jpeg,.png,.webp,.txt,.docx,.xlsx"><div class="help">Supported: PDF, JPEG, PNG, WebP, TXT, DOCX, XLSX. Files are stored privately and served through an access-controlled route.</div></div>
            </div>
            <div class="form-actions">
                <button class="btn secondary" type="submit" name="save_mode" value="draft">Save draft</button>
                <button class="btn" type="submit" name="save_mode" value="submit" onclick="return confirm('Submit this report for verification? It will not be visible to investors or investees until approved.')">Submit for verification</button>
                <span class="help">A submitted report must be reviewed and explicitly verified before publication.</span>
            </div>
        </form>
    </section>
    <?php
    layout_end();
}

function page_report_view(array $user): void
{
    $id = (int)($_GET['id'] ?? 0);
    $report = get_report($id);
    if (!$report) {
        flash('Report not found.', 'danger');
        redirect('dashboard');
    }
    $tx = get_transaction((int)$report['transaction_id']);
    if (!$tx || !user_can_access_transaction($user, $tx)) {
        layout_start('Access denied', 'transactions');
        echo '<div class="empty">You do not have access to that report.</div>';
        layout_end();
        return;
    }
    $isPrudent = $user['role'] === 'prudent';
    if (!$isPrudent && $report['status'] !== 'published') {
        layout_start('Access denied', 'transactions');
        echo '<div class="empty">This monitoring record is still a draft and has not been published to investors or investees.</div>';
        layout_end();
        return;
    }
    $history = report_history_for($id);
    $evidence = evidence_for_report($id);
    $isSuperseded = (int)$report['superseded_by'] > 0;
    layout_start('Report ' . $report['title'], 'transactions');
    ?>
    <section class="card">
        <div class="row" style="align-items:flex-start">
            <div>
                <div class="eyebrow"><?= e($tx['ref']) ?> · <?= e($tx['commodity']) ?></div>
                <h2 style="font-size:1.6rem;margin:6px 0 8px"><?= e($report['title']) ?></h2>
                <div class="btn-row">
                    <?= status_badge($report['status']) ?>
                    <span class="badge muted">Version <?= (int)$report['version'] ?></span>
                    <?php if ($isSuperseded): ?><span class="badge warn">Superseded</span><?php endif; ?>
                </div>
            </div>
            <div class="btn-row">
                <?php if ($isPrudent && $report['status'] === 'draft'): ?>
                    <a class="btn" href="?page=report_edit&transaction_id=<?= (int)$tx['id'] ?>&id=<?= $id ?>">Continue editing</a>
                <?php endif; ?>
                <?php if ($isPrudent && $report['status'] === 'submitted'): ?>
                    <form method="post" onsubmit="return confirm('Approve and publish this submitted monitoring report?')"><input type="hidden" name="action" value="verify_report"><input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>"><input type="hidden" name="report_id" value="<?= $id ?>"><button class="btn" type="submit">Verify & publish</button></form>
                <?php endif; ?>
                <?php if ($isPrudent && $report['status'] === 'published' && !$isSuperseded): ?>
                    <a class="btn secondary" href="?page=report_edit&transaction_id=<?= (int)$tx['id'] ?>&amend=<?= $id ?>">Create amendment</a>
                <?php endif; ?>
                <a class="btn ghost" href="?page=transaction&id=<?= (int)$tx['id'] ?>">Transaction</a>
            </div>
        </div>
    </section>

    <?php if ($isSuperseded): ?>
        <div class="sim-note">This report has been superseded by a newer published version. It remains visible for audit history.</div>
    <?php endif; ?>

    <div class="grid-2">
        <section class="card">
            <div class="report-block">
                <h3>Summary</h3>
                <p><?= e($report['summary'] ?? '') ?></p>
            </div>
            <div class="report-block">
                <h3>Findings</h3>
                <p><?= e($report['findings'] ?? '') ?></p>
            </div>
        </section>
        <section class="card">
            <div class="metric-line"><span class="label">Verified procurement volume</span><span class="value"><?= $report['verified_procurement_volume'] !== null ? e(number_format((float)$report['verified_procurement_volume'], 2)) . ' ' . e($tx['commodity_unit']) : '—' ?></span></div>
            <div class="metric-line"><span class="label">Expected procurement volume</span><span class="value"><?= e(number_format((float)$tx['expected_procurement_volume'], 2)) ?> <?= e($tx['commodity_unit']) ?></span></div>
            <div class="metric-line"><span class="label">Market price observation</span><span class="value"><?= $report['market_price_observation'] !== null ? e(money2($report['market_price_observation'])) : '—' ?></span></div>
            <div class="metric-line"><span class="label">Created</span><span class="value"><?= e(format_datetime($report['created_at'])) ?></span></div>
            <div class="metric-line"><span class="label">Submitted</span><span class="value"><?= e(format_datetime($report['submitted_at'] ?? null)) ?></span></div>
            <div class="metric-line"><span class="label">Verified</span><span class="value"><?= e(format_datetime($report['verified_at'])) ?></span></div>
            <div class="metric-line"><span class="label">Published</span><span class="value"><?= e(format_datetime($report['published_at'])) ?></span></div>
        </section>
    </div>

    <section class="card">
        <div class="section-head"><div><div class="eyebrow">Supporting evidence</div><h2>Evidence attached to this report</h2></div></div>
        <?php if (!$evidence): ?>
            <div class="empty">No evidence is attached to this report.</div>
        <?php else: ?>
            <div class="table-wrap">
                <table>
                    <thead><tr><th>File</th><th>Caption</th><th>Uploaded</th><th></th></tr></thead>
                    <tbody>
                    <?php foreach ($evidence as $ev): ?>
                        <tr>
                            <td><strong><?= e($ev['file_name']) ?></strong><div class="tiny muted"><?= e($ev['mime_type']) ?></div></td>
                            <td><?= e($ev['caption'] ?? '') ?></td>
                            <td><?= e(format_date($ev['uploaded_at'])) ?></td>
                            <td><a class="btn ghost small" href="?page=evidence_file&id=<?= (int)$ev['id'] ?>" target="_blank" rel="noopener">Open</a></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </section>

    <section class="card">
        <div class="section-head"><div><div class="eyebrow">Audit history</div><h2>Creation, verification and amendments</h2></div></div>
        <div class="timeline">
            <?php foreach ($history as $h): ?>
                <div class="timeline-item">
                    <div class="timeline-dot"></div>
                    <div class="timeline-body">
                        <div class="row" style="gap:8px"><strong><?= e(ucfirst(str_replace('_', ' ', $h['action']))) ?></strong><span class="tiny muted"><?= e(format_datetime($h['created_at'])) ?></span></div>
                        <div class="small muted"><?= e($h['note'] ?? '') ?></div>
                        <div class="tiny muted"><?= e($h['user_name'] ?? 'System') ?></div>
                    </div>
                </div>
            <?php endforeach; ?>
        </div>
    </section>
    <?php
    layout_end();
}

function page_prices(array $user): void
{
    // Show the full configured market universe, not only commodities in the
    // current user's transactions. Include any portfolio-specific commodity
    // so custom transaction names remain visible as well.
    $commodities = [];
    foreach (commodity_definitions() as $key => $definition) {
        $commodities[$key] = ucwords($key);
    }
    foreach (accessible_transactions($user) as $tx) {
        $key = normalize_commodity($tx['commodity']);
        $commodities[$key] = $tx['commodity'];
    }
    ksort($commodities, SORT_NATURAL | SORT_FLAG_CASE);
    layout_start('Market intelligence', 'prices');
    ?>
    <section class="card">
        <div class="section-head">
            <div>
                <div class="eyebrow">External market data + clearly labelled fallback</div>
                <h2>Commodity market prices</h2>
            </div>
            <form method="post">
                <input type="hidden" name="action" value="refresh_prices">
                <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
                <button class="btn secondary small" type="submit">Refresh market data</button>
            </form>
        </div>
        <div class="help" style="margin-bottom:16px">Market quotes use MetalCharts for supported metals, Alpha Vantage for documented commodity series, and Yahoo Finance futures where mapped. Provider data is cached to limit requests. Sesame remains simulated because these providers do not document a sesame series. Quotes older than 24 hours are marked <strong>Stale</strong>. Prices are informational and are not a valuation or trading recommendation.</div>
        <div class="grid-3">
            <?php foreach ($commodities as $key => $label): ?>
                <?php render_market_card(['commodity' => $label]); ?>
            <?php endforeach; ?>
        </div>
    </section>
    <?php
    layout_end();
}

function page_alerts(array $user): void
{
    $alerts = get_alerts_for_user($user);
    $isPrudent = $user['role'] === 'prudent';
    layout_start('Risk alerts', 'alerts');
    ?>
    <section class="card">
        <div class="section-head">
            <div><div class="eyebrow">Automated monitoring</div><h2>Portfolio risk alerts</h2></div>
        </div>
        <?php if (!$alerts): ?>
            <div class="empty">No alerts are visible to this account.</div>
        <?php else: ?>
            <div class="stack">
                <?php foreach ($alerts as $alert): ?>
                    <div class="report-block">
                        <div class="row" style="align-items:flex-start">
                            <div>
                                <div class="btn-row">
                                    <strong><?= e($alert['title']) ?></strong>
                                    <?= severity_badge($alert['severity']) ?>
                                    <?= status_badge($alert['status']) ?>
                                </div>
                                <div class="small muted" style="margin-top:6px"><?= e($alert['message']) ?></div>
                                <div class="tiny muted" style="margin-top:6px"><?= e($alert['ref'] ?? '') ?> · <?= e($alert['commodity'] ?? '') ?> · detected <?= e(format_datetime($alert['detected_at'])) ?></div>
                            </div>
                            <div class="btn-row">
                                <a class="btn ghost small" href="?page=transaction&id=<?= (int)$alert['transaction_id'] ?>">Open transaction</a>
                                <?php if ($isPrudent && $alert['status'] === 'open'): ?>
                                    <form method="post">
                                        <input type="hidden" name="action" value="resolve_alert">
                                        <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
                                        <input type="hidden" name="alert_id" value="<?= (int)$alert['id'] ?>">
                                        <input type="hidden" name="transaction_id" value="<?= (int)$alert['transaction_id'] ?>">
                                        <button class="btn secondary small" type="submit">Mark resolved</button>
                                    </form>
                                <?php endif; ?>
                            </div>
                        </div>
                    </div>
                <?php endforeach; ?>
            </div>
        <?php endif; ?>
    </section>
    <?php
    layout_end();
}

function page_activity(array $user): void
{
    require_prudent();
    $logs = db()->query("SELECT l.*, u.name AS user_name FROM audit_logs l LEFT JOIN users u ON u.id = l.user_id ORDER BY l.created_at DESC, l.id DESC LIMIT 150")->fetchAll();
    layout_start('Audit trail', 'activity');
    ?>
    <section class="card">
        <div class="section-head">
            <div><div class="eyebrow">Traceability</div><h2>Recent activity</h2></div>
        </div>
        <div class="table-wrap">
            <table>
                <thead><tr><th>When</th><th>User</th><th>Action</th><th>Entity</th><th>Details</th></tr></thead>
                <tbody>
                <?php foreach ($logs as $log): ?>
                    <tr>
                        <td class="nowrap"><?= e(format_datetime($log['created_at'])) ?></td>
                        <td><?= e($log['user_name'] ?? 'System') ?></td>
                        <td><strong><?= e($log['action']) ?></strong></td>
                        <td><?= e($log['entity'] ?? '—') ?><?= $log['entity_id'] ? ' #' . (int)$log['entity_id'] : '' ?></td>
                        <td><?= e($log['details'] ?? '') ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>
    <?php
    layout_end();
}

function run_self_tests(): array
{
    $results = [];
    $test = function (string $name, bool $passed, string $detail = '') use (&$results): void {
        $results[] = ['name' => $name, 'passed' => $passed, 'detail' => $detail];
    };

    $alpha = get_transaction_by_ref('ALPHA-SES-001');
    $horizon = get_transaction_by_ref('HORIZON-SOY-001');
    $meridian = get_transaction_by_ref('MERIDIAN-LI-001');

    $soy = market_price_in_tx_terms(['price' => 1000, 'currency' => 'USD cents', 'unit' => 'bushel'], ['commodity' => 'Soybeans', 'commodity_unit' => 'metric tonne'], 1500.0);
    $test('Unit and currency conversion (soybeans)', $soy !== null && abs($soy - 551156) < 100, 'Calculated: ' . money((float)$soy));
    $test('Alpha transaction exists', (bool)$alpha);
    $test('Horizon transaction exists', (bool)$horizon);
    $test('Meridian transaction exists', (bool)$meridian);

    if ($alpha) {
        $test('Alpha outstanding principal = ₦80m', abs(tx_outstanding($alpha) - 80000000) < 1, 'Calculated: ' . money(tx_outstanding($alpha)));
        $test('Alpha procurement shortfall = 20%', abs((tx_shortfall_pct($alpha) ?? 0) - 20) < 0.01, 'Calculated: ' . pct(tx_shortfall_pct($alpha)));
        $test('Alpha verified volume = 80 MT', abs((tx_verified_volume((int)$alpha['id']) ?? 0) - 80) < 0.01);
    }
    if ($horizon) {
        $test('Horizon outstanding principal = ₦50m', abs(tx_outstanding($horizon) - 50000000) < 1, 'Calculated: ' . money(tx_outstanding($horizon)));
    }
    if ($meridian) {
        $test('Meridian outstanding principal = ₦50m', abs(tx_outstanding($meridian) - 50000000) < 1, 'Calculated: ' . money(tx_outstanding($meridian)));
    }

    $investorAId = (int)db()->query("SELECT id FROM investors WHERE name = 'Investor A'")->fetchColumn();
    $investorBId = (int)db()->query("SELECT id FROM investors WHERE name = 'Investor B'")->fetchColumn();
    $test('Investor A exposure = ₦130m', abs(investor_exposure($investorAId) - 130000000) < 1, 'Calculated: ' . money(investor_exposure($investorAId)));
    $test('Investor B exposure = ₦50m', abs(investor_exposure($investorBId) - 50000000) < 1, 'Calculated: ' . money(investor_exposure($investorBId)));

    $userB = db()->query("SELECT * FROM users WHERE email = 'investor.b@example.test'")->fetch();
    if ($alpha && $userB) {
        $test('Investor B cannot access Alpha transaction', !user_can_access_transaction($userB, $alpha));
    }
    $alphaUser = db()->query("SELECT * FROM users WHERE email = 'alpha@example.test'")->fetch();
    if ($alpha && $horizon && $alphaUser) {
        $test('Alpha investee can access its own transaction', user_can_access_transaction($alphaUser, $alpha));
        $test('Alpha investee cannot access Horizon transaction', !user_can_access_transaction($alphaUser, $horizon));
    }

    if ($alpha) {
        $before = tx_verified_volume((int)$alpha['id']);
        $draftId = insert_row('monitoring_reports', [
            'transaction_id' => (int)$alpha['id'],
            'title' => 'Temporary test draft',
            'summary' => 'Test draft',
            'verified_procurement_volume' => 100,
            'status' => 'draft',
            'version' => 99,
            'created_by' => 1,
            'created_at' => date('Y-m-d H:i:s'),
            'updated_at' => date('Y-m-d H:i:s'),
        ]);
        $after = tx_verified_volume((int)$alpha['id']);
        $test('Draft report does not change verified volume', abs((float)$before - (float)$after) < 0.01, 'Before: ' . number_format((float)$before, 2) . ', after: ' . number_format((float)$after, 2));
        db()->exec('DELETE FROM monitoring_reports WHERE id = ' . (int)$draftId);
    }

    if ($userB && $alpha) {
        $investorBAlerts = get_alerts_for_user($userB);
        $alphaAlertVisibleToInvestorB = false;
        foreach ($investorBAlerts as $visibleAlert) {
            if ((int)$visibleAlert['transaction_id'] === (int)$alpha['id']) {
                $alphaAlertVisibleToInvestorB = true;
                break;
            }
        }
        $test('Investor B cannot see Investor A alert', !$alphaAlertVisibleToInvestorB);
    }

    return $results;
}

function page_tests(array $user): void
{
    require_prudent();
    $results = run_self_tests();
    $passed = count(array_filter($results, fn($r) => $r['passed']));
    $total = count($results);
    layout_start('Self tests', 'tests');
    ?>
    <section class="card">
        <div class="section-head">
            <div><div class="eyebrow">Critical workflow checks</div><h2>Application self-tests</h2></div>
            <span class="badge <?= $passed === $total ? 'success' : 'danger' ?>"><?= $passed ?> / <?= $total ?> passed</span>
        </div>
        <div class="table-wrap">
            <table>
                <thead><tr><th>Test</th><th>Result</th><th>Detail</th></tr></thead>
                <tbody>
                <?php foreach ($results as $r): ?>
                    <tr>
                        <td><?= e($r['name']) ?></td>
                        <td><?= $r['passed'] ? '<span class="badge success">Pass</span>' : '<span class="badge danger">Fail</span>' ?></td>
                        <td class="small muted"><?= e($r['detail']) ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <div class="help" style="margin-top:14px">These checks exercise dynamic calculations, seeded exposure figures, role-based access and draft/published isolation. They are not a replacement for a full test suite.</div>
    </section>
    <?php
    layout_end();
}

function transaction_activities(int $txId): array
{
    $stmt = db()->prepare("SELECT a.*, u.name AS created_by_name FROM commercial_activities a LEFT JOIN users u ON u.id = a.created_by WHERE a.transaction_id = ? ORDER BY a.activity_date DESC, a.id DESC");
    $stmt->execute([$txId]);
    return $stmt->fetchAll();
}

function investor_allocation(int $txId, int $investorId): float
{
    $stmt = db()->prepare("SELECT capital_contribution FROM transaction_investors WHERE transaction_id = ? AND investor_id = ? AND access_status = 'active'");
    $stmt->execute([$txId, $investorId]);
    $value = $stmt->fetchColumn();
    if ($value !== false && (float)$value > 0) return (float)$value;
    $tx = get_transaction($txId);
    if (!$tx) return 0.0;
    $count = db()->prepare("SELECT COUNT(*) FROM transaction_investors WHERE transaction_id = ? AND access_status = 'active'");
    $count->execute([$txId]);
    $shares = max(1, (int)$count->fetchColumn());
    return (float)$tx['capital_deployed'] / $shares;
}

function investor_repaid_share(int $txId, int $investorId): float
{
    $stmt = db()->prepare("SELECT COALESCE(SUM(amount),0) FROM repayments WHERE transaction_id = ?");
    $stmt->execute([$txId]);
    $totalRepaid = (float)$stmt->fetchColumn();
    $tx = get_transaction($txId);
    if (!$tx || (float)$tx['capital_deployed'] <= 0) return 0.0;
    return $totalRepaid * (investor_allocation($txId, $investorId) / (float)$tx['capital_deployed']);
}

function update_profile_record(string $type, int $id, array $data): void
{
    if (!in_array($type, ['investor', 'investee'], true)) throw new InvalidArgumentException('Invalid profile type.');
    $table = $type === 'investor' ? 'investors' : 'investees';
    if ($type === 'investee') {
        $stmt = db()->prepare("UPDATE investees SET name=?, sector=?, contact_name=?, email=?, phone=?, address=?, notes=?, status=? WHERE id=?");
        $stmt->execute([$data['name'], $data['sector'], $data['contact_name'], $data['email'], $data['phone'], $data['address'], $data['notes'], $data['status'], $id]);
    } else {
        $stmt = db()->prepare("UPDATE investors SET name=?, contact_name=?, email=?, phone=?, address=?, notes=?, status=? WHERE id=?");
        $stmt->execute([$data['name'], $data['contact_name'], $data['email'], $data['phone'], $data['address'], $data['notes'], $data['status'], $id]);
    }
}

/* ============================================================
   ACTION HANDLERS
   ============================================================ */

function handle_login(): void
{
    $email = strtolower(trim((string)($_POST['email'] ?? '')));
    $password = (string)($_POST['password'] ?? '');
    $stmt = db()->prepare("SELECT * FROM users WHERE email = ?");
    $stmt->execute([$email]);
    $user = $stmt->fetch();
    if (!$user || !password_verify($password, $user['password_hash'])) {
        flash('Invalid email or password.', 'danger');
        redirect('login');
    }
    session_regenerate_id(true);
    $_SESSION['user_id'] = (int)$user['id'];
    audit('auth.login', 'user', (int)$user['id']);
    redirect('dashboard');
}

function handle_create_transaction(): void
{
    $user = require_prudent();
    $investeeId = (int)($_POST['investee_id'] ?? 0);
    $investorIds = array_values(array_unique(array_filter(array_map('intval', (array)($_POST['investor_ids'] ?? [])), fn($v) => $v > 0)));
    $commodity = trim((string)($_POST['commodity'] ?? ''));
    $unit = trim((string)($_POST['commodity_unit'] ?? 'metric tonne'));
    $capital = (float)($_POST['capital_deployed'] ?? 0);
    $expected = (float)($_POST['expected_procurement_volume'] ?? 0);
    $threshold = (float)($_POST['procurement_deviation_threshold'] ?? 10);
    $procurementPrice = (float)($_POST['procurement_price'] ?? 0);
    $sellingPrice = (float)($_POST['projected_selling_price'] ?? 0);
    $contractRef = trim((string)($_POST['contract_ref'] ?? ''));
    $startDate = (string)($_POST['start_date'] ?? date('Y-m-d'));
    $maturityDate = (string)($_POST['maturity_date'] ?? date('Y-m-d', strtotime('+90 days')));
    if ($investeeId <= 0 || !$investorIds || $commodity === '' || $capital <= 0 || $expected <= 0) {
        flash('Select an investee and at least one investor, then complete the required transaction values.', 'danger');
        redirect('transaction_new');
    }
    $check = db()->prepare('SELECT COUNT(*) FROM investees WHERE id = ? AND status = \'active\'');
    $check->execute([$investeeId]);
    if ((int)$check->fetchColumn() !== 1) { flash('Select an active investee profile.', 'danger'); redirect('transaction_new'); }
    $placeholders = implode(',', array_fill(0, count($investorIds), '?'));
    $check = db()->prepare("SELECT COUNT(*) FROM investors WHERE status = 'active' AND id IN ({$placeholders})");
    $check->execute($investorIds);
    if ((int)$check->fetchColumn() !== count($investorIds)) { flash('One or more selected investor profiles are unavailable.', 'danger'); redirect('transaction_new'); }
    $clean = preg_replace('/[^A-Za-z]/', '', $commodity);
    $ref = 'TX-' . strtoupper(substr($clean ?: 'COM', 0, 3)) . '-' . date('ymd') . '-' . strtoupper(bin2hex(random_bytes(2)));
    $pdo = db();
    $pdo->beginTransaction();
    try {
        $txId = insert_row('transactions', [
            'ref' => $ref, 'investee_id' => $investeeId, 'commodity' => $commodity,
            'commodity_unit' => $unit ?: 'metric tonne', 'capital_deployed' => $capital,
            'expected_procurement_volume' => $expected, 'procurement_deviation_threshold' => max(0, $threshold),
            'procurement_price' => max(0, $procurementPrice), 'projected_selling_price' => max(0, $sellingPrice),
            'start_date' => $startDate, 'maturity_date' => $maturityDate, 'status' => 'active',
            'created_by' => (int)$user['id'], 'created_at' => date('Y-m-d H:i:s'),
        ]);
        $allocation = round($capital / count($investorIds), 2);
        $allocated = 0.0;
        foreach ($investorIds as $index => $investorId) {
            $contribution = $index === count($investorIds) - 1 ? round($capital - $allocated, 2) : $allocation;
            $allocated += $contribution;
            insert_row('transaction_investors', [
                'transaction_id' => $txId, 'investor_id' => $investorId,
                'contract_ref' => $contractRef, 'access_status' => 'active',
                'granted_at' => date('Y-m-d H:i:s'), 'capital_contribution' => $contribution,
            ]);
        }
        $pdo->commit();
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
    audit('transaction.created', 'transaction', $txId, $ref . '; investors=' . implode(',', $investorIds));
    flash('Transaction created and allocated across ' . count($investorIds) . ' investor(s).', 'success');
    redirect('transaction', ['id' => $txId]);
}

function handle_save_profile(): void
{
    require_prudent();
    $type = (string)($_POST['profile_type'] ?? '');
    $id = (int)($_POST['profile_id'] ?? 0);
    $name = trim((string)($_POST['name'] ?? ''));
    if (!in_array($type, ['investor', 'investee'], true) || $name === '') {
        flash('Choose a profile type and provide a name.', 'danger'); redirect('profiles');
    }
    $table = $type === 'investor' ? 'investors' : 'investees';
    $data = [
        'name' => $name, 'sector' => trim((string)($_POST['sector'] ?? '')),
        'contact_name' => trim((string)($_POST['contact_name'] ?? '')),
        'email' => trim((string)($_POST['email'] ?? '')), 'phone' => trim((string)($_POST['phone'] ?? '')),
        'address' => trim((string)($_POST['address'] ?? '')), 'notes' => trim((string)($_POST['notes'] ?? '')),
        'status' => in_array($_POST['status'] ?? 'active', ['active','inactive'], true) ? (string)$_POST['status'] : 'active',
    ];
    if ($id > 0) {
        $profileExists = db()->prepare("SELECT id FROM {$table} WHERE id=?");
        $profileExists->execute([$id]);
        if (!$profileExists->fetchColumn()) { flash('The selected profile could not be found.', 'danger'); redirect('profiles'); }
        update_profile_record($type, $id, $data);
        audit($type . '.profile_updated', $type, $id, $name);
        flash(ucfirst($type) . ' profile updated.', 'success');
    } else {
        if ($type === 'investor') unset($data['sector']);
        $data['created_at'] = date('Y-m-d H:i:s');
        $profileId = insert_row($table, $data);
        audit($type . '.profile_created', $type, $profileId, $name);
        flash(ucfirst($type) . ' profile created.', 'success');
    }
    // An optional portal login can be provisioned for a newly created profile.
    $portalPassword = (string)($_POST['portal_password'] ?? '');
    $profileId = $id > 0 ? $id : (int)($profileId ?? 0);
    if ($portalPassword !== '') {
        if (strlen($portalPassword) < 12) {
            flash('Profile saved, but the portal password must contain at least 12 characters. No login was created.', 'danger');
            redirect('profiles');
        }
        $email = strtolower(trim($data['email']));
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            flash('Profile saved, but a valid email is required to create a portal login.', 'danger');
            redirect('profiles');
        }
        $exists = db()->prepare('SELECT id FROM users WHERE email=?'); $exists->execute([$email]);
        if ($exists->fetchColumn()) {
            flash('Profile saved, but that email already has a portal account.', 'warning');
            redirect('profiles');
        }
        $linkColumn = $type === 'investor' ? 'investor_id' : 'investee_id';
        $accountName = $data['contact_name'] !== '' ? $data['contact_name'] : $data['name'];
        insert_row('users', [
            'name'=>$accountName, 'email'=>$email, 'password_hash'=>password_hash($portalPassword, PASSWORD_DEFAULT),
            'role'=>$type, $linkColumn=>$profileId, 'created_at'=>date('Y-m-d H:i:s'),
        ]);
        audit($type . '.portal_login_created','user', (int)db()->lastInsertId(), $email);
        flash(ucfirst($type) . ' portal login created. Share the temporary credentials securely and ask the user to change the password.', 'success');
    }
    redirect('profiles');
}

function handle_update_milestone(): void
{
    [$user, $tx] = require_prudent_transaction((int)($_POST['transaction_id'] ?? 0));
    $id = (int)($_POST['milestone_id'] ?? 0);
    $txId = (int)$tx['id'];
    $status = (string)($_POST['status'] ?? 'pending');
    if (!in_array($status, ['pending','in_progress','completed','delayed','at_risk'], true)) $status = 'pending';
    $check = db()->prepare('SELECT id FROM milestones WHERE id = ? AND transaction_id = ?');
    $check->execute([$id, $txId]);
    if (!$check->fetchColumn()) { flash('Milestone not found.', 'danger'); redirect('transaction', ['id'=>$txId]); }
    db()->prepare('UPDATE milestones SET status = ? WHERE id = ? AND transaction_id = ?')->execute([$status,$id,$txId]);
    audit('milestone.status_updated', 'milestone', $id, $status . ' by ' . $user['name']);
    if ($status === 'delayed' || $status === 'at_risk') {
        create_alert($txId, 'milestone_' . $status, $status === 'delayed' ? 'high' : 'medium', 'Milestone ' . str_replace('_',' ',$status), 'A transaction milestone has been marked ' . str_replace('_',' ',$status) . '. Review the schedule and agree corrective actions.');
    } else {
        resolve_alerts($txId, 'milestone_delayed');
        resolve_alerts($txId, 'milestone_at_risk');
    }
    if ($status === 'completed') resolve_alerts($txId, 'milestone_overdue_' . $id);
    flash('Milestone status updated.', 'success'); redirect('transaction', ['id'=>$txId]);
}

function handle_add_activity(): void
{
    [$user, $tx] = require_prudent_transaction((int)($_POST['transaction_id'] ?? 0));
    $txId = (int)$tx['id'];
    $type = trim((string)($_POST['activity_type'] ?? ''));
    $date = (string)($_POST['activity_date'] ?? date('Y-m-d'));
    $description = trim((string)($_POST['description'] ?? ''));
    $quantityRaw = trim((string)($_POST['quantity'] ?? ''));
    $quantity = $quantityRaw === '' ? null : (float)$quantityRaw;
    $unit = trim((string)($_POST['unit'] ?? ''));
    $party = trim((string)($_POST['responsible_party'] ?? ''));
    $status = (string)($_POST['activity_status'] ?? 'completed');
    if ($type === '' || $description === '' || !in_array($status,['planned','in_progress','completed','delayed'],true)
        || ($quantity !== null && $quantity < 0)
        || !preg_match('/^\\d{4}-\\d{2}-\\d{2}$/', $date)
        || !checkdate((int)substr($date,5,2),(int)substr($date,8,2),(int)substr($date,0,4))) {
        flash('Complete the activity type and description.', 'danger'); redirect('transaction',['id'=>$txId]);
    }
    $id = insert_row('commercial_activities', [
        'transaction_id'=>$txId, 'activity_type'=>$type, 'activity_date'=>$date, 'description'=>$description,
        'quantity'=>$quantity, 'unit'=>$unit, 'responsible_party'=>$party, 'status'=>$status,
        'evidence_reference'=>trim((string)($_POST['evidence_reference'] ?? '')),
        'created_by'=>(int)$user['id'], 'created_at'=>date('Y-m-d H:i:s'),
    ]);
    audit('commercial_activity.recorded','commercial_activity',$id,$type . ': ' . $description);
    if ($status === 'delayed') create_alert($txId,'commercial_activity_delayed','medium','Commercial activity delayed',$type . ' has been marked delayed.');
    flash('Commercial activity recorded.', 'success'); redirect('transaction',['id'=>$txId]);
}

function handle_verify_report(): void
{
    $user = require_prudent();
    $id = (int)($_POST['report_id'] ?? 0);
    $report = get_report($id);
    if (!$report || $report['status'] !== 'submitted') { flash('Only submitted reports can be verified and published.', 'danger'); redirect('transactions'); }
    $txId = (int)$report['transaction_id'];
    $now = date('Y-m-d H:i:s');
    db()->prepare("UPDATE monitoring_reports SET status='published', verified_by=?, verified_at=?, published_at=?, updated_at=? WHERE id=? AND status='submitted'")->execute([(int)$user['id'],$now,$now,$now,$id]);
    if ((int)$report['parent_report_id'] > 0) {
        db()->prepare('UPDATE monitoring_reports SET superseded_by=? WHERE id=?')->execute([$id,(int)$report['parent_report_id']]);
        report_history_add((int)$report['parent_report_id'],'superseded','Superseded by report #' . $id,(int)$user['id']);
    }
    report_history_add($id,'verified_and_published','Reviewed and verified by ' . $user['name'] . '; published to authorised parties.',(int)$user['id']);
    recalculate_transaction_risk($txId);
    audit('report.verified_and_published','monitoring_report',$id);
    flash('Report verified and published. Published metrics and authorised dashboards have been updated.','success');
    redirect('report_view',['id'=>$id]);
}

function handle_add_milestone(): void
{
    [$user, $tx] = require_prudent_transaction((int)($_POST['transaction_id'] ?? 0));
    $txId = (int)$tx['id'];
    $title = trim((string)($_POST['title'] ?? ''));
    $due = (string)($_POST['due_date'] ?? '');
    $targetRaw = trim((string)($_POST['target_value'] ?? ''));
    $target = $targetRaw !== '' ? (float)$targetRaw : null;
    $unit = trim((string)($_POST['unit'] ?? ''));
    if ($title === '' || !preg_match('/^\\d{4}-\\d{2}-\\d{2}$/', $due)
        || !checkdate((int)substr($due,5,2),(int)substr($due,8,2),(int)substr($due,0,4))
        || ($target !== null && $target < 0)) {
        flash('Milestone title and due date are required.', 'danger');
        redirect('transaction', ['id' => $txId]);
    }
    insert_row('milestones', [
        'transaction_id' => $txId,
        'title' => $title,
        'due_date' => $due,
        'target_value' => $target,
        'unit' => $unit,
        'status' => 'pending',
        'created_at' => date('Y-m-d H:i:s'),
    ]);
    audit('milestone.created', 'milestone', (int)db()->lastInsertId(), $title);
    flash('Milestone added.', 'success');
    redirect('transaction', ['id' => $txId]);
}

function handle_record_repayment(): void
{
    [$user, $tx] = require_prudent_transaction((int)($_POST['transaction_id'] ?? 0));
    $txId = (int)$tx['id'];
    $amount = (float)($_POST['amount'] ?? 0);
    $outstanding = tx_outstanding($tx);
    if ($amount <= 0) {
        flash('Repayment amount must be positive.', 'danger');
        redirect('transaction', ['id' => $txId]);
    }
    if ($amount > $outstanding + 0.01) {
        flash('Repayment exceeds the outstanding principal.', 'danger');
        redirect('transaction', ['id' => $txId]);
    }
    $date = (string)($_POST['repayment_date'] ?? date('Y-m-d'));
    if (!preg_match('/^\\d{4}-\\d{2}-\\d{2}$/', $date)
        || !checkdate((int)substr($date,5,2),(int)substr($date,8,2),(int)substr($date,0,4))) {
        flash('Enter a valid repayment date.', 'danger');
        redirect('transaction', ['id' => $txId]);
    }
    $ref = trim((string)($_POST['reference'] ?? ''));
    $notes = trim((string)($_POST['notes'] ?? ''));
    insert_row('repayments', [
        'transaction_id' => $txId,
        'amount' => $amount,
        'repayment_date' => $date,
        'reference' => $ref,
        'notes' => $notes,
        'recorded_by' => (int)current_user()['id'],
        'created_at' => date('Y-m-d H:i:s'),
    ]);
    recalculate_transaction_risk($txId);
    audit('repayment.recorded', 'transaction', $txId, money($amount));
    flash('Repayment recorded. Outstanding exposure updated.', 'success');
    redirect('transaction', ['id' => $txId]);
}

function handle_add_recommendation(): void
{
    [$user, $tx] = require_prudent_transaction((int)($_POST['transaction_id'] ?? 0));
    $txId = (int)$tx['id'];
    $title = trim((string)($_POST['title'] ?? ''));
    $action = trim((string)($_POST['action'] ?? ''));
    $priority = (string)($_POST['priority'] ?? 'medium');
    if ($txId <= 0 || $title === '' || $action === '') {
        flash('Recommendation title and action are required.', 'danger');
        redirect('transaction', ['id' => $txId]);
    }
    if (!in_array($priority, ['high', 'medium', 'low'], true)) {
        $priority = 'medium';
    }
    insert_row('recommendations', [
        'transaction_id' => $txId,
        'title' => $title,
        'action' => $action,
        'priority' => $priority,
        'status' => 'open',
        'created_by' => (int)current_user()['id'],
        'created_at' => date('Y-m-d H:i:s'),
    ]);
    audit('recommendation.created', 'recommendation', (int)db()->lastInsertId(), $title);
    flash('Recommendation recorded and made visible to the investor and investee.', 'success');
    redirect('transaction', ['id' => $txId]);
}

function handle_update_recommendation(): void
{
    [$user, $tx] = require_prudent_transaction((int)($_POST['transaction_id'] ?? 0));
    $id = (int)($_POST['recommendation_id'] ?? 0);
    $txId = (int)$tx['id'];
    $status = (string)($_POST['status'] ?? 'open');
    $owned = db()->prepare('SELECT id FROM recommendations WHERE id = ? AND transaction_id = ?');
    $owned->execute([$id, $txId]);
    if (!$owned->fetchColumn()) {
        flash('Recommendation not found for this transaction.', 'danger');
        redirect('transaction', ['id' => $txId]);
    }
    if (!in_array($status, ['open', 'in_progress', 'done'], true)) {
        $status = 'open';
    }
    db()->prepare("UPDATE recommendations SET status = ? WHERE id = ? AND transaction_id = ?")->execute([$status, $id, $txId]);
    audit('recommendation.updated', 'recommendation', $id, $status);
    flash('Recommendation status updated.', 'success');
    redirect('transaction', ['id' => $txId]);
}

function handle_resolve_alert(): void
{
    [$user, $tx] = require_prudent_transaction((int)($_POST['transaction_id'] ?? 0));
    $id = (int)($_POST['alert_id'] ?? 0);
    $txId = (int)$tx['id'];
    $stmt = db()->prepare("UPDATE risk_alerts SET status = 'resolved', resolved_at = ? WHERE id = ? AND transaction_id = ? AND status = 'open'");
    $stmt->execute([date('Y-m-d H:i:s'), $id, $txId]);
    if ($stmt->rowCount() < 1) {
        flash('Open alert not found for this transaction.', 'warning');
        redirect('transaction', ['id' => $txId]);
    }
    audit('alert.resolved', 'risk_alert', $id);
    flash('Alert marked resolved.', 'success');
    redirect('transaction', ['id' => $txId]);
}

function handle_save_report(): void
{
    $user = require_prudent();
    $txId = (int)($_POST['transaction_id'] ?? 0);
    $tx = get_transaction($txId);
    if (!$tx) {
        flash('Transaction not found.', 'danger');
        redirect('transactions');
    }
    $reportId = (int)($_POST['report_id'] ?? 0);
    $parentId = (int)($_POST['parent_report_id'] ?? 0);
    $title = trim((string)($_POST['title'] ?? ''));
    if ($title === '') {
        $title = 'Monitoring report — ' . $tx['ref'];
    }
    $summary = trim((string)($_POST['summary'] ?? ''));
    $findings = trim((string)($_POST['findings'] ?? ''));
    $observationRaw = trim((string)($_POST['market_price_observation'] ?? ''));
    $observation = $observationRaw === '' ? null : (float)$observationRaw;
    $verifiedRaw = trim((string)($_POST['verified_procurement_volume'] ?? ''));
    $verified = $verifiedRaw === '' ? null : (float)$verifiedRaw;
    $mode = (string)($_POST['save_mode'] ?? 'draft');
    if ($mode === 'submit' && ($summary === '' || $verified === null)) {
        flash('A summary and verified procurement volume are required before submitting for verification.', 'danger');
        redirect('report_edit', $reportId > 0 ? ['transaction_id' => $txId, 'id' => $reportId] : ['transaction_id' => $txId]);
    }
    $now = date('Y-m-d H:i:s');
    if ($reportId > 0) {
        $report = get_report($reportId);
        if (!$report || (int)$report['transaction_id'] !== $txId) {
            flash('Report not found.', 'danger');
            redirect('transaction', ['id' => $txId]);
        }
        if ($report['status'] !== 'draft') {
            flash('Published reports are immutable. Create an amendment instead.', 'danger');
            redirect('report_view', ['id' => $reportId]);
        }
        db()->prepare("UPDATE monitoring_reports SET title = ?, summary = ?, verified_procurement_volume = ?, market_price_observation = ?, findings = ?, updated_at = ? WHERE id = ?")->execute([
            $title, $summary, $verified, $observation, $findings, $now, $reportId,
        ]);
        report_history_add($reportId, 'updated', 'Draft updated', (int)$user['id']);
        audit('report.draft_updated', 'monitoring_report', $reportId);
    } else {
        $version = 1;
        if ($parentId > 0) {
            $parent = get_report($parentId);
            if (!$parent || (int)$parent['transaction_id'] !== $txId || $parent['status'] !== 'published') {
                flash('Amendments must reference a published report belonging to this transaction.', 'danger');
                redirect('transaction', ['id' => $txId]);
            }
            $version = ((int)$parent['version']) + 1;
        }
        $reportId = insert_row('monitoring_reports', [
            'transaction_id' => $txId,
            'title' => $title,
            'summary' => $summary,
            'verified_procurement_volume' => $verified,
            'market_price_observation' => $observation,
            'findings' => $findings,
            'status' => 'draft',
            'version' => $version,
            'parent_report_id' => $parentId > 0 ? $parentId : null,
            'created_by' => (int)$user['id'],
            'created_at' => $now,
            'updated_at' => $now,
        ]);
        report_history_add($reportId, $parentId > 0 ? 'amendment_draft_created' : 'created', $parentId > 0 ? 'Amendment draft created' : 'Draft created', (int)$user['id']);
        audit('report.created', 'monitoring_report', $reportId);
    }
    upload_evidence_files($_FILES['evidence'] ?? null, $txId, $reportId);

    if ($mode === 'submit') {
        db()->prepare("UPDATE monitoring_reports SET status = 'submitted', submitted_at = ?, updated_at = ? WHERE id = ? AND status = 'draft'")->execute([$now, $now, $reportId]);
        report_history_add($reportId, 'submitted_for_verification', 'Submitted for independent verification by ' . $user['name'], (int)$user['id']);
        audit('report.submitted_for_verification', 'monitoring_report', $reportId);
        flash('Report submitted for verification. It remains unpublished until an authorised reviewer approves it.', 'success');
    } else {
        flash('Draft saved. It does not affect verified metrics or investor/investee dashboards until submitted, verified and published.', 'success');
    }
    redirect('report_view', ['id' => $reportId]);
}

function handle_refresh_prices(): void
{
    require_login();
    $commodities = [];
    foreach (commodity_definitions() as $key => $definition) {
        $commodities[$key] = ucwords($key);
    }
    foreach (accessible_transactions(current_user()) as $tx) {
        $key = normalize_commodity($tx['commodity']);
        $commodities[$key] = $tx['commodity'];
    }
    // Respect provider-aware cache TTLs. This refreshes the wider watchlist
    // without needlessly forcing a request for every commodity on every click.
    foreach ($commodities as $label) {
        refresh_market_price($label);
    }
    audit('market.refreshed', null, null, implode(', ', array_keys($commodities)));
    flash('Market data refresh checked the configured commodity watchlist. Cached quotes were respected; unavailable feeds remain clearly labelled.', 'success');
    redirect('prices');
}

function serve_evidence_file(): void
{
    $user = current_user();
    if (!$user) {
        http_response_code(403);
        exit('Forbidden');
    }
    $id = (int)($_GET['id'] ?? 0);
    $ev = get_evidence($id);
    if (!$ev) {
        http_response_code(404);
        exit('Not found');
    }
    $tx = get_transaction((int)$ev['transaction_id']);
    if (!$tx || !user_can_access_transaction($user, $tx)) {
        http_response_code(403);
        exit('Forbidden');
    }
    if ($user['role'] !== 'prudent') {
        $report = $ev['report_id'] ? get_report((int)$ev['report_id']) : null;
        if (!$report || $report['status'] !== 'published') {
            http_response_code(403);
            exit('Forbidden');
        }
    }
    $path = (string)($ev['file_path'] ?? '');
    if ($path === '' || !is_file($path)) {
        http_response_code(404);
        exit('File not found');
    }
    header('Content-Type: ' . ($ev['mime_type'] ?: 'application/octet-stream'));
    header('Content-Disposition: inline; filename="' . basename((string)$ev['file_name']) . '"');
    header('Content-Length: ' . filesize($path));
    readfile($path);
    exit;
}

/* ============================================================
   BOOTSTRAP + ROUTING
   ============================================================ */

try {
    init_db();
    // Re-evaluate date-driven risk conditions on each authenticated app request.
    if (!empty($_SESSION['user_id'])) {
        $riskRows = db()->query("SELECT id FROM transactions WHERE status != 'closed'")->fetchAll(PDO::FETCH_COLUMN);
        foreach ($riskRows as $riskTxId) recalculate_transaction_risk((int)$riskTxId);
    }
} catch (Throwable $e) {
    error_log('Prudent Monitoring startup failed: ' . get_class($e));
    http_response_code(503);
    header('Content-Type: text/plain; charset=utf-8');
    exit('Prudent Monitoring is temporarily unavailable. Please check the database configuration or contact the administrator.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string)($_POST['action'] ?? '');
    $fallback = current_user() ? 'dashboard' : 'login';
    if (!verify_csrf($_POST['csrf'] ?? null)) {
        flash('Security token expired or invalid. Please try again.', 'danger');
        redirect($fallback);
    }
    if ($action === 'login') {
        handle_login();
    }
    if (!current_user()) {
        flash('Please sign in to continue.', 'danger');
        redirect('login');
    }
    switch ($action) {
        case 'create_transaction':
            handle_create_transaction();
            break;
        case 'save_profile':
            handle_save_profile();
            break;
        case 'update_milestone':
            handle_update_milestone();
            break;
        case 'add_activity':
            handle_add_activity();
            break;
        case 'verify_report':
            handle_verify_report();
            break;
        case 'add_milestone':
            handle_add_milestone();
            break;
        case 'record_repayment':
            handle_record_repayment();
            break;
        case 'add_recommendation':
            handle_add_recommendation();
            break;
        case 'update_recommendation':
            handle_update_recommendation();
            break;
        case 'resolve_alert':
            handle_resolve_alert();
            break;
        case 'save_report':
            handle_save_report();
            break;
        case 'refresh_prices':
            handle_refresh_prices();
            break;
        default:
            flash('Unknown action.', 'danger');
            redirect($fallback);
    }
}

$page = (string)($_GET['page'] ?? 'dashboard');

if ($page === 'evidence_file') {
    serve_evidence_file();
}

if ($page === 'logout') {
    if (current_user()) {
        audit('auth.logout', 'user', (int)current_user()['id']);
    }
    session_destroy();
    redirect('login');
}

if ($page === 'login') {
    page_login();
    exit;
}

$user = require_login();

switch ($page) {
    case 'dashboard':
        page_dashboard($user);
        break;
    case 'transactions':
        page_transactions($user);
        break;
    case 'profiles':
        if ($user['role'] !== 'prudent') { http_response_code(403); page_dashboard($user); break; }
        page_profiles($user);
        break;
    case 'transaction':
        page_transaction($user);
        break;
    case 'transaction_new':
        page_transaction_new($user);
        break;
    case 'report_edit':
        page_report_edit($user);
        break;
    case 'report_view':
        page_report_view($user);
        break;
    case 'prices':
        page_prices($user);
        break;
    case 'alerts':
        page_alerts($user);
        break;
    case 'activity':
        page_activity($user);
        break;
    case 'tests':
        page_tests($user);
        break;
    default:
        page_dashboard($user);
}
