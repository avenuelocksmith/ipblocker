<?php
// recaptcha-verify.php
// Endpoint POSTed to by the challenge page. Validates the reCAPTCHA v3 token
// via Google siteverify. On success, removes the IP from asrc.txt and
// issues a signed as_pass cookie. On timeout, records the device fingerprint
// into dsrc.txt.

define('IPBLOCKER_LIB_ONLY', true);
require_once __DIR__ . '/ipblocker-config.php';
require_once __DIR__ . '/blocklist';

header('Content-Type: application/json; charset=UTF-8');
header('Cache-Control: no-store');

function respond($status, array $body) {
    http_response_code($status);
    echo json_encode($body);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    respond(405, ['ok' => false, 'message' => 'Method not allowed']);
}

$raw = file_get_contents('php://input');
$data = json_decode($raw ?: '', true);
if (!is_array($data)) {
    respond(400, ['ok' => false, 'message' => 'Invalid JSON body']);
}

$token     = isset($data['token'])     ? (string) $data['token']     : '';
$client_fp = isset($data['client_fp']) ? (string) $data['client_fp'] : '';
if ($token === '') {
    respond(400, ['ok' => false, 'message' => 'Missing token']);
}

$ip  = $_SERVER['REMOTE_ADDR']     ?? 'UNKNOWN';
$ua  = $_SERVER['HTTP_USER_AGENT'] ?? 'UNKNOWN';
$now = time();
$ts  = gmdate('Y-m-d\TH:i:s\Z');

$blocklist_file    = __DIR__ . '/asrc.txt';
$device_block_file = __DIR__ . '/dsrc.txt';

// Read and verify the challenge-issued timestamp cookie.
$elapsed = null;
if (!empty($_COOKIE['as_challenge_ts'])) {
    $payload = verifyCookie($_COOKIE['as_challenge_ts'], PASS_COOKIE_SECRET);
    if ($payload !== null && strpos($payload, 'ts:') === 0) {
        $issued = (int) substr($payload, 3);
        $elapsed = $now - $issued;
    }
}
if ($elapsed === null) {
    // No valid challenge cookie -- treat as a direct POST from a bot.
    respond(400, ['ok' => false, 'message' => 'Missing or invalid challenge token']);
}

$device_fp = computeDeviceFingerprint();

// -------------------- timeout branch --------------------
if ($elapsed > CHALLENGE_TIMEOUT_SECONDS) {
    $key = deviceSigKey($device_fp, $device_fp['kind'] === 'fb' ? $client_fp : null);
    appendDeviceBlock($key, $ip, $ts, ($_SERVER['HTTP_REFERER'] ?? ''), $ua, $device_block_file);
    setcookie('as_challenge_ts', '', ['expires' => $now - 3600, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
    respond(403, ['ok' => false, 'blocked' => true, 'message' => 'Challenge timeout exceeded.']);
}

// -------------------- within timeout: call Google reCAPTCHA siteverify --------------------
$post = http_build_query([
    'secret'   => RECAPTCHA_SECRET,
    'response' => $token,
    'remoteip' => $ip,
]);

$ch = curl_init('https://www.google.com/recaptcha/api/siteverify');
curl_setopt_array($ch, [
    CURLOPT_POST           => true,
    CURLOPT_POSTFIELDS     => $post,
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_TIMEOUT        => 8,
    CURLOPT_CONNECTTIMEOUT => 4,
]);
$response = curl_exec($ch);
$curl_err = curl_error($ch);
curl_close($ch);

if ($response === false) {
    respond(502, ['ok' => false, 'message' => 'Verification upstream error: ' . $curl_err]);
}

$verify = json_decode($response, true);
if (!is_array($verify) || empty($verify['success'])) {
    // reCAPTCHA rejected the token but we're NOT past the timeout yet, so no
    // device block. Let the user try again on the challenge page.
    respond(200, [
        'ok'      => false,
        'blocked' => false,
        'message' => 'Verification failed, please try again.',
    ]);
}

// reCAPTCHA v3 score check: score ranges from 0.0 (bot) to 1.0 (human).
$score = isset($verify['score']) ? (float) $verify['score'] : 0.0;
if ($score < RECAPTCHA_SCORE_THRESHOLD) {
    respond(200, [
        'ok'      => false,
        'blocked' => false,
        'message' => 'Verification score too low, please try again.',
    ]);
}

// Success: remove the IP from asrc.txt, issue pass cookie, clear ts cookie.
removeIpFromPool($ip, $blocklist_file);
issuePassCookie($ip, $device_fp, PASS_COOKIE_SECRET, PASS_COOKIE_TTL);
setcookie('as_challenge_ts', '', ['expires' => $now - 3600, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);

$return_to = $_COOKIE['as_return'] ?? '/';
// Only allow same-origin redirects.
if (!is_string($return_to) || $return_to === '' || $return_to[0] !== '/') {
    $return_to = '/';
}
setcookie('as_return', '', ['expires' => $now - 3600, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);

respond(200, ['ok' => true, 'redirect' => $return_to]);
