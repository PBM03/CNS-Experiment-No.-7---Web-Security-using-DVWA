<?php
declare(strict_types=1);

/**
 * secure_reflected_xss.php
 * Example: Secure handling for reflected XSS vulnerabilities.
 * - Validates user input using allowlist and length checks
 * - Encodes output for HTML/JS safely
 * - Adds defense-in-depth headers and CSP with nonces
 * - Demonstrates secure, context-aware rendering
 */

/* ------------------------ Session & Cookie Hardening ------------------------ */
ini_set('session.use_strict_mode', '1');     // disallow uninitialized session IDs
ini_set('session.use_only_cookies', '1');    // prevent session ID in URL
session_set_cookie_params([
    'lifetime' => 0,
    'path'     => '/',
    'secure'   => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
    'httponly' => true,
    'samesite' => 'Lax'
]);
session_start();

/* ------------------------ Content Security Policy (CSP) ------------------------ */
if (empty($_SESSION['csp_nonce'])) {
    $_SESSION['csp_nonce'] = bin2hex(random_bytes(16));
}
$csp_nonce = $_SESSION['csp_nonce'];

// Security response headers
header("X-Content-Type-Options: nosniff");
header("Referrer-Policy: no-referrer-when-downgrade");
header("Permissions-Policy: geolocation=()");
header("Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-{$csp_nonce}'; object-src 'none'; base-uri 'self';");

/* ------------------------ Helper Functions ------------------------ */
function html_escape(string $value): string {
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function attr_escape(string $value): string {
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function js_encode($data): string {
    $json = json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    return $json !== false ? $json : 'null';
}

/* ------------------------ Input Validation ------------------------ */
function filter_search_query($input): ?string {
    if (!is_string($input)) return null;
    $trim = trim($input);
    if ($trim === '' || mb_strlen($trim, 'UTF-8') > 200) return null;
    // allow only letters, digits, spaces, and basic punctuation
    if (preg_match('/^[\p{L}\p{N}\s\-\.\,\_@#&\(\)\'"]+$/u', $trim)) {
        return $trim;
    }
    return null;
}

/* ------------------------ Request Handling ------------------------ */
$searchTerm = null;
$errorMessages = [];

if (in_array($_SERVER['REQUEST_METHOD'], ['GET', 'POST'], true)) {
    $rawQuery = $_REQUEST['q'] ?? null;
    $validatedQuery = filter_search_query($rawQuery);

    if ($validatedQuery === null) {
        if (!empty($rawQuery)) {
            $errorMessages[] = 'Invalid or too long input. Please adjust your search.';
        }
    } else {
        $searchTerm = $validatedQuery;
        // (Example only — use prepared statements for real DB queries)
        $results = [
            ['title' => "Result 1 for {$searchTerm}", 'summary' => "Short summary of {$searchTerm}"],
            ['title' => 'Result 2', 'summary' => 'Another relevant item']
        ];
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Secure Search — Reflected XSS Protected</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
</head>
<body>
    <h1>Search Page (XSS Protected)</h1>

    <?php if (!empty($errorMessages)): ?>
        <div role="alert">
            <ul>
                <?php foreach ($errorMessages as $msg): ?>
                    <li><?php echo html_escape($msg); ?></li>
                <?php endforeach; ?>
            </ul>
        </div>
    <?php endif; ?>

    <form method="get" action="">
        <label for="q">Enter Query:</label>
        <input id="q" name="q" type="text" maxlength="200"
               value="<?php echo $searchTerm !== null ? attr_escape($searchTerm) : ''; ?>">
        <button type="submit">Search</button>
    </form>

    <?php if ($searchTerm !== null): ?>
        <h2>Search Results for: <?php echo html_escape($searchTerm); ?></h2>
        <ul>
            <?php foreach ($results as $row): ?>
                <li>
                    <strong><?php echo html_escape($row['title']); ?></strong><br>
                    <small><?php echo html_escape($row['summary']); ?></small>
                </li>
            <?php endforeach; ?>
        </ul>
    <?php elseif (!empty($_REQUEST['q'])): ?>
        <p>Invalid query submitted. Please use valid characters only.</p>
    <?php endif; ?>

    <script nonce="<?php echo $csp_nonce; ?>">
        const serverContext = <?php echo js_encode([
            'search' => $searchTerm ?? '',
            'timestamp' => time()
        ]); ?>;
        console.log('serverContext:', serverContext);
    </script>

    <footer>
        <small>© Sardar Patel Institute of Technology, Department of Computer Engineering</small>
    </footer>
</body>
</html>