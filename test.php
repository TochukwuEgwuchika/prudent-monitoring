
<?php
header('Content-Type: text/plain');

$envPath = __DIR__ . '/.env';

echo "=== PRUDENT ENVIRONMENT DIAGNOSTICS ===\n\n";

echo "PHP cURL: " . (extension_loaded('curl') ? 'Enabled' : 'Disabled') . "\n";
echo "OpenSSL: " . (extension_loaded('openssl') ? 'Enabled' : 'Disabled') . "\n";
echo "URL fopen: " . (ini_get('allow_url_fopen') ? 'Enabled' : 'Disabled') . "\n";

$drivers = PDO::getAvailableDrivers();

echo "PDO MySQL: " . (in_array('mysql', $drivers) ? 'Enabled' : 'Disabled') . "\n";
echo "PDO SQLite: " . (in_array('sqlite', $drivers) ? 'Enabled' : 'Disabled') . "\n\n";

echo ".env path: " . $envPath . "\n";
echo ".env exists: " . (is_file($envPath) ? 'Yes' : 'No') . "\n";
echo ".env readable: " . (is_readable($envPath) ? 'Yes' : 'No') . "\n\n";

if (is_file($envPath) && is_readable($envPath)) {
    foreach (file($envPath, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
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

        if (strlen($value) >= 2) {
            if (
                ($value[0] === '"' && str_ends_with($value, '"')) ||
                ($value[0] === "'" && str_ends_with($value, "'"))
            ) {
                $value = substr($value, 1, -1);
            }
        }

        if (getenv($name) === false) {
            putenv($name . '=' . $value);
        }
    }
}

echo "MetalCharts key configured: "
    . (getenv('METALCHARTS_API_KEY') ? 'Yes' : 'No') . "\n";

echo "Alpha Vantage key configured: "
    . (getenv('ALPHA_VANTAGE_API_KEY') ? 'Yes' : 'No') . "\n";
