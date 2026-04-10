<?php
// recaptcha-challenge.php
// Rendered (via include) by blocklist when a visitor needs to pass reCAPTCHA v3.
// Emits the challenge page HTML and stamps as_challenge_ts + as_return cookies.

if (!defined('RECAPTCHA_SITE_KEY')) {
    require_once __DIR__ . '/ipblocker-config.php';
    require_once __DIR__ . '/blocklist';
}

$now = time();
$payload = 'ts:' . $now;
$ts_cookie = signCookie($payload, PASS_COOKIE_SECRET);
setcookie('as_challenge_ts', $ts_cookie, [
    'expires'  => $now + CHALLENGE_TIMEOUT_SECONDS + 60,
    'path'     => '/',
    'secure'   => true,
    'httponly' => true,
    'samesite' => 'Lax',
]);

$return_to = $_SERVER['REQUEST_URI'] ?? '/';
setcookie('as_return', $return_to, [
    'expires'  => $now + CHALLENGE_TIMEOUT_SECONDS + 60,
    'path'     => '/',
    'secure'   => true,
    'httponly' => true,
    'samesite' => 'Lax',
]);

$deadline_ms = ($now + CHALLENGE_TIMEOUT_SECONDS) * 1000;
$site_key    = htmlspecialchars(RECAPTCHA_SITE_KEY, ENT_QUOTES, 'UTF-8');

header('Content-Type: text/html; charset=UTF-8');
?><!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Verifying your request</title>
<script src="https://www.google.com/recaptcha/api.js?render=<?php echo $site_key; ?>"></script>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         max-width: 560px; margin: 8vh auto; padding: 24px; color: #222; }
  h1 { font-size: 1.35rem; margin: 0 0 12px; }
  p  { line-height: 1.5; }
  .countdown { font-variant-numeric: tabular-nums; font-weight: 600; }
  .error { color: #b00020; margin-top: 12px; display: none; }
  .widget { margin: 20px 0; }
  .recaptcha-terms { font-size: 0.85em; color: #666; }
  .recaptcha-terms a { color: #4285f4; }
</style>
</head>
<body>
  <h1>One moment while we verify your request</h1>
  <p>This site is protected by automated abuse detection. Please wait while we
     verify your request. You have <span class="countdown" id="cd">--:--</span>
     before the request is declined.</p>
  <div class="widget" id="recaptcha-status">
    <p>Verifying automatically&hellip;</p>
  </div>
  <p class="error" id="err"></p>
  <p class="recaptcha-terms">This site is protected by reCAPTCHA and the Google
     <a href="https://policies.google.com/privacy">Privacy Policy</a> and
     <a href="https://policies.google.com/terms">Terms of Service</a> apply.</p>

<script>
(function () {
  var DEADLINE = <?php echo $deadline_ms; ?>;

  function pad(n) { return n < 10 ? '0' + n : '' + n; }
  function tick() {
    var ms = DEADLINE - Date.now();
    var el = document.getElementById('cd');
    if (ms <= 0) {
      el.textContent = '00:00';
      return;
    }
    var s = Math.floor(ms / 1000);
    el.textContent = pad(Math.floor(s / 60)) + ':' + pad(s % 60);
    setTimeout(tick, 500);
  }
  tick();

  function sha256Hex(str) {
    var enc = new TextEncoder().encode(str);
    return crypto.subtle.digest('SHA-256', enc).then(function (buf) {
      return Array.from(new Uint8Array(buf))
        .map(function (b) { return b.toString(16).padStart(2, '0'); })
        .join('');
    });
  }

  function canvasFp() {
    try {
      var c = document.createElement('canvas');
      c.width = 240; c.height = 60;
      var ctx = c.getContext('2d');
      ctx.textBaseline = 'top';
      ctx.font = "14px 'Arial'";
      ctx.fillStyle = '#f60';
      ctx.fillRect(0, 0, 62, 20);
      ctx.fillStyle = '#069';
      ctx.fillText('ipblocker.fp', 2, 15);
      ctx.fillStyle = 'rgba(102,204,0,0.7)';
      ctx.fillText('ipblocker.fp', 4, 17);
      return c.toDataURL();
    } catch (e) { return 'canvas:err'; }
  }

  function webglFp() {
    try {
      var c = document.createElement('canvas');
      var gl = c.getContext('webgl') || c.getContext('experimental-webgl');
      if (!gl) return 'webgl:none';
      var dbg = gl.getExtension('WEBGL_debug_renderer_info');
      var vendor = dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : '';
      var renderer = dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : '';
      return vendor + '|' + renderer + '|' + gl.getParameter(gl.VERSION);
    } catch (e) { return 'webgl:err'; }
  }

  function fontFp() {
    // Cheap font heuristic: measure widths of a fixed string in several families.
    var families = ['serif', 'sans-serif', 'monospace', 'Arial', 'Times New Roman', 'Courier New'];
    var out = [];
    try {
      var span = document.createElement('span');
      span.style.position = 'absolute';
      span.style.left = '-9999px';
      span.style.fontSize = '72px';
      span.textContent = 'mmmmmmmmmmlli';
      document.body.appendChild(span);
      for (var i = 0; i < families.length; i++) {
        span.style.fontFamily = families[i];
        out.push(families[i] + ':' + span.offsetWidth + 'x' + span.offsetHeight);
      }
      document.body.removeChild(span);
    } catch (e) { return 'font:err'; }
    return out.join(',');
  }

  function collectClientFp() {
    var parts = [
      navigator.userAgent || '',
      navigator.language || '',
      (navigator.languages || []).join(','),
      navigator.platform || '',
      navigator.hardwareConcurrency || '',
      navigator.deviceMemory || '',
      screen.width + 'x' + screen.height + 'x' + screen.colorDepth,
      (Intl.DateTimeFormat().resolvedOptions().timeZone) || '',
      canvasFp(),
      webglFp(),
      fontFp()
    ];
    return sha256Hex(parts.join('|'));
  }

  var clientFpPromise = collectClientFp().catch(function () { return 'clientfp:err'; });

  var SITE_KEY = <?php echo json_encode(RECAPTCHA_SITE_KEY); ?>;

  function submitToken(token) {
    clientFpPromise.then(function (client_fp) {
      return fetch('/wp-content/uploads/recaptcha-verify.php', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify({ token: token, client_fp: client_fp })
      });
    }).then(function (res) {
      return res.json().then(function (j) { return { status: res.status, body: j }; });
    }).then(function (r) {
      if (r.body && r.body.ok) {
        window.location = r.body.redirect || '/';
        return;
      }
      if (r.body && r.body.blocked) {
        document.body.innerHTML = '<h1>Request declined</h1><p>Your session has been blocked. If you believe this is a mistake, please try again later.</p>';
        return;
      }
      var err = document.getElementById('err');
      err.textContent = (r.body && r.body.message) || 'Verification failed. Please try again.';
      err.style.display = 'block';
      retryAfterDelay();
    }).catch(function () {
      var err = document.getElementById('err');
      err.textContent = 'Network error. Please reload the page.';
      err.style.display = 'block';
    });
  }

  function executeRecaptcha() {
    grecaptcha.execute(SITE_KEY, { action: 'challenge' }).then(function (token) {
      var status = document.getElementById('recaptcha-status');
      if (status) status.innerHTML = '<p>Verification in progress&hellip;</p>';
      submitToken(token);
    }).catch(function () {
      var err = document.getElementById('err');
      err.textContent = 'reCAPTCHA failed to execute. Please reload the page.';
      err.style.display = 'block';
    });
  }

  function retryAfterDelay() {
    setTimeout(function () { executeRecaptcha(); }, 3000);
  }

  grecaptcha.ready(function () {
    executeRecaptcha();
  });
})();
</script>
</body>
</html>
