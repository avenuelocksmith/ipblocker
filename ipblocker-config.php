<?php
// ipblocker-config.php
// Central config for the blocklist / reCAPTCHA v3 flow. Loaded by blocklist,
// recaptcha-challenge.php, and recaptcha-verify.php.
//
// ===========================================================================
// DEPLOYMENT RUNBOOK
// ===========================================================================
//
// 1. reCAPTCHA v3 keys
//    - Google reCAPTCHA admin console -> https://www.google.com/recaptcha/admin
//    - reCAPTCHA type: Score based (v3)
//    - Domains: asrc.gc.cuny.edu (plus any additional multisite domains)
//    - Copy Site Key into RECAPTCHA_SITE_KEY and Secret Key into RECAPTCHA_SECRET below.
//
// 2. Cookie secret
//    - Generate a random 32-byte hex string and paste into PASS_COOKIE_SECRET:
//        openssl rand -hex 32
//
// 3. TLS fingerprint sources (optional, in priority order)
//
//    Layer 1 (strongest, rarely available on managed shared hosting):
//      If the hosting provider supports a TLS-fingerprinting Apache/nginx
//      module (mod_sslhaf, mod_ja3, or a custom Lua handler), ask them to
//      expose SSL_CLIENT_JA3 / SSL_CLIENT_JA4 / SSL_CLIENT_JA3_HASH into the
//      PHP $_SERVER array. computeDeviceFingerprint() will pick them up
//      automatically. No code change needed.
//
//    Layer 2 (realistic for this site):
//      Cloudflare dashboard -> the zone -> Rules -> Transform Rules
//        -> Modify Request Header -> Create rule
//      Name: Inject JA4 to origin
//      When: all incoming requests
//      Set dynamic: header name "cf-ja4" = value "cf.bot_management.ja4"
//      Save + deploy.
//      If Bot Management JA4 isn't available on the plan, create a second
//      rule "cf-ja3-hash" = "cf.bot_management.ja3_hash".
//      If neither is available, skip this step -- layer 3 (header + JS)
//      takes over automatically.
//
//    Layer 3 (always available):
//      No setup required. The challenge page collects a JS client-hint hash
//      (canvas, webgl, screen, timezone, fonts) and mixes it with a SHA-256
//      of request-header fields on the server.
//
//    After deploying layer 1 or 2, tail the PHP error log and confirm the
//    debug line "[ipblocker] fingerprint kind=tls|ja4|ja3|fb" reports
//    something other than "fb". The debug line self-disables after 10
//    requests by writing .fp-debug.done in the uploads folder.
//
// 4. Upload files to wp-content/uploads/:
//      blocklist                     (main include, loaded from wp-config.php)
//      ipblocker-config.php          (this file)
//      recaptcha-challenge.php
//      recaptcha-verify.php
//    asrc.txt and dsrc.txt are created automatically on first run.
//
// 5. Confirm wp-config.php still has:
//      require __DIR__ . '/wp-content/uploads/blocklist';
//    (or equivalent path) loaded as early as possible.
//
// 6. Update the existing 24h cron that truncates asrc.txt to ALSO truncate
//    dsrc.txt. Example:
//      0 3 * * * truncate -s 0 /path/to/wp-content/uploads/asrc.txt
//      0 3 * * * truncate -s 0 /path/to/wp-content/uploads/dsrc.txt
//
// 7. Verify end-to-end (see "Verification" section of the plan doc).
//
// ===========================================================================

// Google reCAPTCHA v3 keys. Replace with the values from the admin console.
define('RECAPTCHA_SITE_KEY', 'REPLACE_WITH_SITE_KEY');
define('RECAPTCHA_SECRET',   'REPLACE_WITH_SECRET_KEY');

// Minimum reCAPTCHA v3 score (0.0-1.0, where 1.0 = most likely human).
// Requests scoring below this threshold are treated as verification failures.
define('RECAPTCHA_SCORE_THRESHOLD', 0.5);

// How long the user has to complete reCAPTCHA before we record their device
// signature into dsrc.txt and hard-block them.
define('CHALLENGE_TIMEOUT_SECONDS', 180);

// Secret used to HMAC the as_challenge_ts and as_pass cookies. Must be at
// least 32 bytes of random data. Do NOT reuse across sites.
define('PASS_COOKIE_SECRET', 'REPLACE_WITH_openssl_rand_hex_32');

// How long a successful reCAPTCHA pass is honored for benign requests from
// the same IP + device fingerprint. Suspicious requests still re-challenge
// regardless of this cookie.
define('PASS_COOKIE_TTL', 30 * 60); // 30 minutes
