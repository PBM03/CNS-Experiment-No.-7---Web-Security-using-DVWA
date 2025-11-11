<?php
/**
 * secure_session.php
 *
 * Secure session handling example for DVWA-style apps.
 * - Enforces strict session usage
 * - Uses cookie-only sessions
 * - Sets safe cookie attributes (HttpOnly, SameSite, Secure when over HTTPS)
 * - Regenerates session IDs on sensitive events
 * - Maintains a server-side random token validated against a session-backed cookie
 *
 * Requires PHP 7.3+ for named session cookie parameters support.
 */

// ---------------------- Runtime session hardening ----------------------
ini_set('session.use_strict_mode', '1');   // reject uninitialised session IDs
ini_set('session.use_only_cookies', '1');  // disallow SID in URL
ini_set('session.cookie_httponly', '1');   // prevent JS access to session cookie
// Enable this when serving over HTTPS:
// ini_set('session.cookie_secure', '1');

// ---------------------- Cookie parameter configuration ----------------------
$cookie_lifetime = 0; // session cookie (expires on browser close)
$cookie_path     = '/';
$cookie_domain   = ''; // set like '.example.com' if required
$cookie_secure   = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
$cookie_httponly = true;
$cookie_samesite = 'Lax'; // 'Lax' or 'Strict' are recommended

session_set_cookie_params([
    'lifetime' => $cookie_lifetime,
    'path'     => $cookie_path,
    'domain'   => $cookie_domain,
    'secure'   => $cookie_secure,
    'httponly' => $cookie_httponly,
    'samesite' => $cookie_samesite,
]);

// Optional: custom cookie name
session_name('DVWA_SESSID');
session_start();

// ---------------------- Helper: secure random token ----------------------
function secure_random_token(int $bytes = 32): string {
    return bin2hex(random_bytes($bytes)); // 64 hex chars for 32 bytes
}

// ---------------------- On login / identity creation ----------------------
// Call this when establishing a new authenticated session (e.g., after successful login).
function dvwa_create_session_token(): void {
    // Replace the session id to prevent fixation
    session_regenerate_id(true);

    // Generate and store a server-side token
    $token = secure_random_token(32);
    $_SESSION['dvwa_token']   = $token;
    $_SESSION['dvwa_created'] = time();

    // Optionally store a separate cookie for compatibility (HttpOnly recommended)
    global $cookie_path, $cookie_domain, $cookie_secure, $cookie_samesite;
    setcookie('dvwaSession', $token, [
        'expires'  => 0,
        'path'     => $cookie_path,
        'domain'   => $cookie_domain,
        'secure'   => $cookie_secure,
        'httponly' => true,
        'samesite' => $cookie_samesite,
    ]);
}

// ---------------------- Validate session token on each request ----------------------
function dvwa_is_session_token_valid(): bool {
    if (empty($_SESSION['dvwa_token']) || empty($_COOKIE['dvwaSession'])) {
        return false;
    }

    // Constant-time comparison
    return hash_equals($_SESSION['dvwa_token'], $_COOKIE['dvwaSession']);
}

// If token check fails, clear session token and rotate session id
$dvwa_token_ok = dvwa_is_session_token_valid();
if (!$dvwa_token_ok) {
    // If an attacker provided a cookie or the token is missing, rotate and clear.
    session_regenerate_id(true);
    unset($_SESSION['dvwa_token'], $_SESSION['dvwa_created']);

    // Expire the compatibility cookie
    setcookie('dvwaSession', '', [
        'expires'  => time() - 3600,
        'path'     => $cookie_path,
        'domain'   => $cookie_domain,
        'secure'   => $cookie_secure,
        'httponly' => true,
        'samesite' => $cookie_samesite,
    ]);

    // Optionally force a re-login here (application specific)
    // header('Location: /login.php'); exit;
}

// ---------------------- Debugging output (remove in production) ----------------------
if (defined('DEBUG') && DEBUG) {
    echo '<pre>';
    echo 'Session ID: ' . session_id() . PHP_EOL;
    echo 'Session dvwa_token: ' . ($_SESSION['dvwa_token'] ?? 'none') . PHP_EOL;
    echo 'Cookie dvwaSession: ' . ($_COOKIE['dvwaSession'] ?? 'none') . PHP_EOL;
    echo '</pre>';
}