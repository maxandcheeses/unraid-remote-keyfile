<?php
/* remote-keyfile webGUI backend.
 *   GET  action=status          settings, pairing, array state, keyfile present, recent log
 *   POST action=save            validate + write settings
 *   POST action=clear-log       empty the plugin's log file (syslog is not touched)
 *   POST action=test|fetch      run the remote-keyfile script (fetch returns at once and works in the background)
 *   POST action=verify          fetch the passphrase now (also with the array running), check it, delete it (asked first)
 *   POST action=pair            PAIR_HOST, PAIR_PORT: make this server's code, start pairing (background)
 *   POST action=pair-confirm    CODE shown by the key server: finish pairing
 *   POST action=set-server      SERVER_HOST (may be empty), SERVER_PORT: save the key server's address
 *   POST action=check-server    SERVER_HOST, SERVER_PORT: can this server connect to it? (nothing secret sent)
 *   POST action=renew           collect a renewed certificate the key server allowed (same key and passphrase)
 *   POST action=unpair          delete the pairing (the page asks for confirmation first)
 *   POST action=pair-cancel
 *   POST action=install-bundle  BUNDLE (pasted from the key server)
 * POSTs need csrf_token (checked by Unraid's local_prepend.php before this file runs). */
header('Content-Type: application/json');

const DIR     = '/boot/config/plugins/remote-keyfile';
const CONF    = DIR . '/remote-keyfile.cfg';
const SCRIPT  = '/usr/local/emhttp/plugins/remote-keyfile/scripts/remote-keyfile';
const LOG     = '/var/log/remote-keyfile.log';
const VAR_INI = '/var/local/emhttp/var.ini';
const DEFAULTS = ['ENABLED' => 'yes', 'SERVER_HOST' => '', 'SERVER_PORT' => '8443', 'ATTEMPT_TIMEOUT' => '3', 'RETRY_FOR' => '300', 'RETRY_INTERVAL' => '5',
                  'LATE_START' => 'yes', 'NOTIFY_FAIL' => 'browser,email,agents', 'NOTIFY_WARN' => 'browser,email', 'NOTIFY_OK' => '',
                  'KEYFILE_MINUTES' => '5', 'CHECK_FIRST' => 'no'];
const CHANNELS = ['browser', 'email', 'agents'];
const DYNAMIX = '/boot/config/plugins/dynamix/dynamix.cfg';
const AGENTS = '/boot/config/plugins/dynamix/notifications/agents';
/* No format check: only what can't go into a URL or the settings file (spaces, quotes, slashes, @). */
function usable_host($h) { return $h !== '' && strlen($h) <= 253 && !preg_match('#[\s"\'/@\\]#', $h); }
function valid_port($p) { return preg_match('/^\d{1,5}$/', $p) && (int)$p >= 1 && (int)$p <= 65535; }

/* This server's certificate: the name it was paired as and when it expires. */
function client_cert() {
    $pem = @file_get_contents(DIR . '/client.pem');
    $x = $pem ? @openssl_x509_parse($pem) : false;
    $w = trim((string)@file_get_contents(DIR . '/renew_window'));
    return $x ? ['name' => $x['subject']['CN'] ?? '', 'expires' => $x['validTo_time_t'] ?? 0,
                 'window' => ctype_digit($w) ? (int)$w : 30] : null;
}

function fail($msg, $code = 400) { http_response_code($code); echo json_encode(['error' => $msg]); exit; }

/* Same format the script reads: KEY="value" per line, parsed (never sourced/eval'd). */
function read_conf() {
    $c = DEFAULTS; $legacy = ''; $new = false;
    foreach (@file(CONF, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
        if (!preg_match('/^\s*([A-Z_]+)=(.*)$/', $line, $m)) continue;
        $v = $m[2];
        if (preg_match('/^"(.*)"$/', $v, $q) || preg_match("/^'(.*)'$/", $v, $q)) $v = $q[1];
        if ($m[1] === 'NOTIFY') $legacy = $v;
        if (strpos($m[1], 'NOTIFY_') === 0) $new = true;
        if (array_key_exists($m[1], DEFAULTS)) $c[$m[1]] = $v;
    }
    if (!$new && $legacy === 'none') { $c['NOTIFY_FAIL'] = ''; $c['NOTIFY_WARN'] = ''; }   /* before 2026.12.04 */
    if (!$new && $legacy === 'all') $c['NOTIFY_OK'] = 'browser';
    return $c;
}

/* Which channels Unraid can deliver to (Settings -> Notifications): email needs a server and a recipient,
 * agents need at least one agent. Browser always works. */
function channels() {
    $m = (array)(@parse_ini_file(DYNAMIX, true)['ssmtp'] ?? []);
    return ['browser' => true, 'email' => ($m['server'] ?? '') !== '' && ($m['RcptTo'] ?? '') !== '',
            'agents' => is_dir(AGENTS) && count(array_diff(scandir(AGENTS) ?: [], ['.', '..'])) > 0];
}

function write_conf($c) {
    @mkdir(dirname(CONF), 0700, true);
    $out = '';
    foreach (DEFAULTS as $k => $_) $out .= $k . '="' . $c[$k] . "\"\n";
    $tmp = CONF . '.tmp';
    $old = umask(077);
    $ok = file_put_contents($tmp, $out) !== false && chmod($tmp, 0600) && rename($tmp, CONF);
    umask($old);
    if (!$ok) fail('could not write ' . CONF, 500);
}

function run_script(...$args) {
    exec(escapeshellarg(SCRIPT) . ' ' . implode(' ', array_map('escapeshellarg', $args)) . ' 2>&1', $out, $rc);
    return ['ok' => $rc === 0, 'output' => implode("\n", $out)];
}

function pair_status() {
    $p = [];
    foreach (explode("\n", run_script('pair-status')['output']) as $l)
        if (preg_match('/^([a-z]+)=(.*)$/', $l, $m)) $p[$m[1]] = $m[2];
    return $p;
}

function status() {
    $c = read_conf();
    $v = (array)@parse_ini_file(VAR_INI);
    exec('pgrep -f ' . escapeshellarg(SCRIPT . ' worker'), $_o, $rc);
    $paired = is_file(DIR . '/client.pem') && is_file(DIR . '/ca.pem');
    return [
        'config'  => $c,
        'channels' => channels(),
        'paired'  => $paired,
        'client'  => $paired ? client_cert() : null,
        'array'   => ['mdState' => $v['mdState'] ?? '', 'fsState' => $v['fsState'] ?? '', 'startArray' => $v['startArray'] ?? ''],
        'keyfile' => is_file($v['luksKeyfile'] ?? '/root/keyfile'),
        'worker'  => $rc === 0,
        'pair'    => pair_status(),
        'log'     => array_slice(@file(LOG, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [], -100),
    ];
}

function num($c, $k, $min, $max, $label) {
    $v = trim($_POST[$k] ?? $c[$k]);
    if (!preg_match('/^\d{1,5}$/', $v) || (int)$v < $min || (int)$v > $max) fail("$label must be $min to $max");
    return (string)(int)$v;
}

$action = $_GET['action'] ?? $_POST['action'] ?? 'status';
$post = $_SERVER['REQUEST_METHOD'] === 'POST';

if ($action === 'status') { echo json_encode(status()); exit; }
if (!$post) fail('POST required', 405);

if ($action === 'save') {
    $c = read_conf();
    $host = trim($_POST['SERVER_HOST'] ?? $c['SERVER_HOST']);
    if ($host !== '' && !usable_host($host)) fail('The key server address can\'t contain spaces, quotes, slashes or @');
    $c['SERVER_HOST'] = $host;
    $c['SERVER_PORT'] = num($c, 'SERVER_PORT', 1, 65535, 'API port');
    $c['ATTEMPT_TIMEOUT'] = num($c, 'ATTEMPT_TIMEOUT', 1, 30, 'Timeout');
    $c['RETRY_FOR'] = num($c, 'RETRY_FOR', 0, 3600, 'Keep retrying for');
    $c['RETRY_INTERVAL'] = num($c, 'RETRY_INTERVAL', 1, 300, 'Retry interval');
    $c['KEYFILE_MINUTES'] = num($c, 'KEYFILE_MINUTES', 1, 60, 'Keyfile minutes');
    $c['ENABLED'] = $_POST['ENABLED'] ?? $c['ENABLED'];
    if (!in_array($c['ENABLED'], ['yes', 'no'], true)) fail('Invalid enable setting');
    $c['LATE_START'] = $_POST['LATE_START'] ?? $c['LATE_START'];
    if (!in_array($c['LATE_START'], ['yes', 'no'], true)) fail('Invalid late start setting');
    $c['CHECK_FIRST'] = $_POST['CHECK_FIRST'] ?? $c['CHECK_FIRST'];
    if (!in_array($c['CHECK_FIRST'], ['yes', 'no'], true)) fail('Invalid check setting');
    if ($c['CHECK_FIRST'] === 'yes' && $c['LATE_START'] !== 'yes') fail('Check the array first needs Late start set to Yes: the plugin starts the array itself');
    foreach (['NOTIFY_FAIL', 'NOTIFY_WARN', 'NOTIFY_OK'] as $k) {
        $v = $_POST[$k] ?? $c[$k];
        $l = $v === '' ? [] : explode(',', $v);
        if (array_diff($l, CHANNELS)) fail('Invalid notification setting');
        $c[$k] = implode(',', array_values(array_intersect(CHANNELS, $l)));   /* known ones, in a fixed order */
    }
    write_conf($c);
    echo json_encode(['saved' => true] + status());
    exit;
}

if ($action === 'clear-log') {
    if (is_file(LOG) && file_put_contents(LOG, '') === false) fail('could not clear ' . LOG, 500);
    echo json_encode(status());
    exit;
}

if ($action === 'pair') {
    $host = trim($_POST['PAIR_HOST'] ?? '');
    $port = trim($_POST['PAIR_PORT'] ?? '') ?: '8443';
    if ($host === '') fail('Enter the key server\'s host name or IP address under Key server first');
    if (!usable_host($host)) fail('The key server address can\'t contain spaces, quotes, slashes or @');
    if (!valid_port($port)) fail('The API port must be 1 to 65535');
    $r = run_script('pair', $host, '--port', $port);
    echo json_encode($r + status());
    exit;
}

if ($action === 'renew') {
    echo json_encode(run_script('renew') + status());
    exit;
}

if ($action === 'unpair') {
    echo json_encode(run_script('unpair') + status());
    exit;
}

if ($action === 'set-server') {
    $host = trim($_POST['SERVER_HOST'] ?? '');
    $port = trim($_POST['SERVER_PORT'] ?? '') ?: '8443';
    if ($host !== '' && !usable_host($host)) fail('The key server address can\'t contain spaces, quotes, slashes or @');
    if (!valid_port($port)) fail('The API port must be 1 to 65535');
    echo json_encode(run_script('set-server', $host, $port) + status());
    exit;
}

if ($action === 'check-server') {
    $host = trim($_POST['SERVER_HOST'] ?? '');
    $port = trim($_POST['SERVER_PORT'] ?? '') ?: '8443';
    if ($host === '') fail('Enter the key server\'s host name or IP address first');
    if (!usable_host($host)) fail('The key server address can\'t contain spaces, quotes, slashes or @');
    if (!valid_port($port)) fail('The API port must be 1 to 65535');
    echo json_encode(run_script('check-server', $host, $port));
    exit;
}

if ($action === 'pair-confirm') {
    $code = trim($_POST['CODE'] ?? '');
    if (!preg_match('/^[A-Za-z0-9 -]{16,24}$/', $code)) fail('Enter the 16-character code the key server shows');
    echo json_encode(run_script('pair-confirm', $code) + status());
    exit;
}

if ($action === 'pair-cancel') {
    echo json_encode(run_script('pair-cancel') + status());
    exit;
}

if ($action === 'install-bundle') {
    $b = (string)($_POST['BUNDLE'] ?? '');
    if (strlen($b) > 32768 || strpos($b, '-----BEGIN PRIVATE KEY-----') === false) fail('Paste the whole client bundle from the key server');
    $tmp = tempnam('/tmp', 'rk-bundle-');
    chmod($tmp, 0600);
    file_put_contents($tmp, $b);
    $r = run_script('install-bundle', $tmp);
    unlink($tmp);
    echo json_encode($r + status());
    exit;
}

if ($action === 'test' || $action === 'fetch' || $action === 'verify') {
    echo json_encode(run_script($action) + status());
    exit;
}

fail('unknown action');
