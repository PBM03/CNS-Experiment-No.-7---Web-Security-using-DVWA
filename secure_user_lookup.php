<?php
declare(strict_types=1);

/**
 * secure_lookup.php
 *
 * Example demonstrating secure handling of user lookups to prevent
 * IDOR and SQL Injection attacks.
 *
 * - Enforces CSRF token validation
 * - Validates input for integers and UUIDs
 * - Uses PDO prepared statements (no string concatenation)
 * - Escapes all outputs safely
 * - Implements cookie/session hardening
 */

/* ----------------------- Secure Session & Cookie Settings ----------------------- */
ini_set('session.use_strict_mode', '1');      // reject invalid/uninitialized session IDs
ini_set('session.use_only_cookies', '1');     // do not include session IDs in URLs

session_set_cookie_params([
    'lifetime' => 0,
    'path'     => '/',
    'secure'   => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
    'httponly' => true,
    'samesite' => 'Lax'
]);

session_start();

/* ----------------------- CSRF Protection Helpers ----------------------- */
function generate_csrf(): string {
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function csrf_is_valid(string $token): bool {
    return isset($_SESSION['csrf_token']) && hash_equals($_SESSION['csrf_token'], $token);
}

/* ----------------------- Input Validation Functions ----------------------- */

// Validate numeric user IDs (positive integers)
function valid_int_id($value): ?int {
    $int = filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
    return $int !== false ? (int)$int : null;
}

// Validate UUID v4 if your system uses UUID identifiers
function valid_uuid(string $candidate): ?string {
    $candidate = trim($candidate);
    if (preg_match('/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$/', $candidate)) {
        return $candidate;
    }
    return null;
}

/* ----------------------- Database Connection (PDO) ----------------------- */
$dsn = 'mysql:host=127.0.0.1;dbname=your_database;charset=utf8mb4';
$dbUser = 'your_db_user';
$dbPass = 'your_db_password';

try {
    $pdo = new PDO($dsn, $dbUser, $dbPass, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false
    ]);
} catch (PDOException $e) {
    error_log('Database connection error: ' . $e->getMessage());
    http_response_code(500);
    exit('Database connection failed.');
}

/* ----------------------- Form Handling Logic ----------------------- */
$userRecord = null;
$errorList = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $posted_token = $_POST['csrf_token'] ?? '';

    // Step 1: CSRF check
    if (!csrf_is_valid($posted_token)) {
        $errorList[] = 'Request verification failed (possible CSRF attempt).';
    } else {
        // Step 2: Validate provided user ID
        $rawInput = $_POST['user_id'] ?? '';
        $intId = valid_int_id($rawInput);
        $uuidId = is_string($rawInput) ? valid_uuid($rawInput) : null;

        try {
            if ($intId !== null) {
                $stmt = $pdo->prepare('SELECT user_id, username, email FROM users WHERE user_id = :uid LIMIT 1');
                $stmt->bindValue(':uid', $intId, PDO::PARAM_INT);
            } elseif ($uuidId !== null) {
                $stmt = $pdo->prepare('SELECT id AS user_id, username, email FROM users WHERE id = :uuid LIMIT 1');
                $stmt->bindValue(':uuid', $uuidId, PDO::PARAM_STR);
            } else {
                $errorList[] = 'User ID format not recognized.';
                $stmt = null;
            }

            if ($stmt !== null) {
                $stmt->execute();
                $userRecord = $stmt->fetch() ?: null;
                if ($userRecord === null) {
                    $errorList[] = 'No matching user found.';
                }
            }
        } catch (PDOException $ex) {
            error_log('Query error: ' . $ex->getMessage());
            $errorList[] = 'Unexpected server error.';
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Secure User Lookup (IDOR & SQLi Safe)</title>
</head>
<body>
    <h1>User Lookup (Secure)</h1>

    <?php if (!empty($errorList)): ?>
        <div role="alert">
            <ul>
                <?php foreach ($errorList as $e): ?>
                    <li><?php echo htmlspecialchars($e, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); ?></li>
                <?php endforeach; ?>
            </ul>
        </div>
    <?php endif; ?>

    <form method="post" action="">
        <label for="user_id">Enter User ID (int or UUID):</label><br>
        <input id="user_id" name="user_id" type="text" required maxlength="100" pattern="[0-9a-fA-F\-]+">
        <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars(generate_csrf(), ENT_QUOTES, 'UTF-8'); ?>">
        <button type="submit">Fetch User</button>
    </form>

    <?php if ($userRecord): ?>
        <h2>Account Details</h2>
        <ul>
            <li><strong>ID:</strong> <?php echo htmlspecialchars((string)$userRecord['user_id'], ENT_QUOTES, 'UTF-8'); ?></li>
            <li><strong>Username:</strong> <?php echo htmlspecialchars((string)$userRecord['username'], ENT_QUOTES, 'UTF-8'); ?></li>
            <li><strong>Email:</strong> <?php echo htmlspecialchars((string)$userRecord['email'], ENT_QUOTES, 'UTF-8'); ?></li>
        </ul>
    <?php endif; ?>
</body>
</html>