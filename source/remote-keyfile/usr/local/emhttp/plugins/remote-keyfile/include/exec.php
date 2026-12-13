<?php
/* remote-keyfile webGUI backend.
 *   GET  action=status          settings, pairing, array state, keyfile present, recent log
 *   POST action=save            any subset of the settings (one Apply section's), each validated, then written
 *   POST action=clear-log       empty the plugin's log file (syslog is not touched)
 *   POST action=test|fetch      run the remote-keyfile script (fetch returns at once and works in the background)
 *   POST action=cancel          stop a running fetch (no keyfile or request left)
 *   POST action=verify          fetch the passphrase now (also with the array running), check it, delete it (asked first)
 *        again=1 (test, verify) the page asking again while the key server waits for approval: not logged each time
 *   POST action=pair            PAIR_HOST, PAIR_PORT: make this server's code, start pairing (background)
 *   POST action=pair-confirm    CODE shown by the key server: finish pairing
 *   POST action=set-server      SERVER_HOST (may be empty), SERVER_PORT: save the key server's address
 *   POST action=check-server    SERVER_HOST, SERVER_PORT: can this server connect to it? (nothing secret sent)
 *   POST action=renew           collect a renewed certificate the key server allowed (same key and passphrase);
 *                               if it asks for approval first, that wait goes on in the background (waiting: true;
 *                               the status's renew_waiting stays true until it ends, and the log says how)
 *   POST action=unpair          delete the pairing (the page asks for confirmation first)
 *   POST action=pair-cancel
 *   POST action=install-bundle  BUNDLE (pasted from the key server)
 * Replies: the status (plus ok/output for actions that run the script), or {"error": "a sentence for people"} with 4xx/5xx.
 * POSTs need csrf_token (checked by Unraid's local_prepend.php before this file runs). */
header('Content-Type: application/json');

const DIR     = '/boot/config/plugins/remote-keyfile';
const CONF    = DIR . '/remote-keyfile.cfg';
const SCRIPT  = '/usr/local/emhttp/plugins/remote-keyfile/scripts/remote-keyfile';
const LOG     = '/var/log/remote-keyfile.log';
const VAR_INI = '/var/local/emhttp/var.ini';
const DEFAULTS = ['ENABLED' => 'yes', 'SERVER_HOST' => '', 'SERVER_PORT' => '8443', 'ATTEMPT_TIMEOUT' => '3', 'RETRY_FOR' => '300', 'RETRY_INTERVAL' => '5',
                  'LATE_START' => 'yes', 'NOTIFY_FAIL' => 'browser,email,agents', 'NOTIFY_WARN' => 'browser,email', 'NOTIFY_OK' => '',
                  'KEYFILE_MINUTES' => '5', 'CHECK_FIRST' => 'no', 'LOG_CLEAR_DAYS' => '30'];
/* Each notification's own channels; one not set yet follows its kind (NOTIFY_FAIL / WARN / OK). Same list as the script. */
const NOTIFY_EVENTS = ['WAITING' => 'WARN', 'NOT_APPROVED' => 'FAIL', 'UNREACHABLE' => 'FAIL', 'NOT_RECEIVED' => 'FAIL',
                       'NOT_FETCHED' => 'FAIL', 'WRONG' => 'FAIL', 'NOT_STARTED' => 'FAIL', 'STARTED' => 'OK',
                       'CERT_EXPIRING' => 'WARN', 'CERT_EXPIRED' => 'FAIL', 'CERT_RENEWED' => 'OK'];
const LEVELS = ['FAIL' => 'alert', 'WARN' => 'warning', 'OK' => 'normal'];   /* Unraid's importance per kind */
function conf_keys() {
    $k = array_keys(DEFAULTS);
    foreach (NOTIFY_EVENTS as $e => $_) { $k[] = 'NOTIFY_' . $e; $k[] = 'NOTIFY_' . $e . '_LEVEL'; }
    return $k;
}
const CHANNELS = ['browser', 'email', 'agents'];
const DYNAMIX = '/boot/config/plugins/dynamix/dynamix.cfg';
const AGENTS = '/boot/config/plugins/dynamix/notifications/agents';
/* No format check: only what can't go into a URL or the settings file (spaces, quotes, slashes, @). */
function usable_host($h) { return $h !== '' && strlen($h) <= 253 && !preg_match('#[\s"\'/@\\]#', $h); }
function valid_port($p) { return preg_match('/^\d{1,5}$/D', $p) && (int)$p >= 1 && (int)$p <= 65535; }
/* [host, port] from the form's $hk / $pk (port 8443 when empty), or fail with a sentence for the page.
 * $need: an empty host is refused ($need is then the sentence). */
function form_addr($hk, $pk, $need = '') {
    $host = trim($_POST[$hk] ?? '');
    $port = trim($_POST[$pk] ?? '') ?: '8443';
    if ($host === '' && $need !== '') fail($need);
    if ($host !== '' && !usable_host($host)) fail('The key server address can\'t contain spaces, quotes, slashes or @');
    if (!valid_port($port)) fail('The API port must be 1 to 65535');
    return [$host, $port];
}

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
        if (in_array($m[1], conf_keys(), true)) $c[$m[1]] = $v;
    }
    if (!$new && $legacy === 'none') { $c['NOTIFY_FAIL'] = ''; $c['NOTIFY_WARN'] = ''; }   /* before 2026.12.04 */
    if (!$new && $legacy === 'all') $c['NOTIFY_OK'] = 'browser';
    foreach (NOTIFY_EVENTS as $e => $kind) {
        if (!array_key_exists('NOTIFY_' . $e, $c)) $c['NOTIFY_' . $e] = $c['NOTIFY_' . $kind];
        if (!in_array($c['NOTIFY_' . $e . '_LEVEL'] ?? '', LEVELS, true)) $c['NOTIFY_' . $e . '_LEVEL'] = LEVELS[$kind];
    }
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
    foreach (conf_keys() as $k) $out .= $k . '="' . ($c[$k] ?? '') . "\"\n";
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

// A pipe keeps the pairing secret out of shell and worker process arguments.
function confirm_pairing($code) {
    $proc = proc_open([SCRIPT, 'pair-confirm', '--stdin'],
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes);
    if (!is_resource($proc)) return ['ok' => false, 'output' => 'Could not start pairing confirmation'];
    fwrite($pipes[0], $code . "\n");
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    $rc = proc_close($proc);
    return ['ok' => $rc === 0, 'output' => rtrim($out, "\r\n")];
}

function pair_status() {
    $p = [];
    foreach (explode("\n", run_script('pair-status')['output']) as $l)
        if (preg_match('/^([a-z]+)=(.*)$/', $l, $m)) $p[$m[1]] = $m[2];
    return $p;
}

function renew_waiting() {   /* a renewal waits for approval in the background (renew --waiter) */
    $pid = trim((string)@file_get_contents('/tmp/remote-keyfile-renew.pid'));
    return ctype_digit($pid) && is_dir("/proc/$pid") && strpos((string)@file_get_contents("/proc/$pid/cmdline"), 'remote-keyfile') !== false;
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
        'step'    => $rc === 0 ? trim((string)@file_get_contents('/tmp/remote-keyfile-step')) : '',
        'renew_waiting' => renew_waiting(),
        'pair'    => pair_status(),
        'log'     => array_slice(@file(LOG, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [], -100),
    ];
}

function num($c, $k, $min, $max, $label) {
    $v = trim($_POST[$k] ?? $c[$k]);
    if (!preg_match('/^\d{1,5}$/D', $v) || (int)$v < $min || (int)$v > $max) fail("$label must be $min to $max");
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
    $c['ATTEMPT_TIMEOUT'] = num($c, 'ATTEMPT_TIMEOUT', 1, 30, 'Timeout per attempt (seconds)');
    $c['RETRY_FOR'] = num($c, 'RETRY_FOR', 0, 3600, 'Keep retrying for (seconds)');
    $c['RETRY_INTERVAL'] = num($c, 'RETRY_INTERVAL', 1, 300, 'The retry interval (seconds)');
    $c['KEYFILE_MINUTES'] = num($c, 'KEYFILE_MINUTES', 1, 60, 'Delete the keyfile after (minutes)');
    $c['LOG_CLEAR_DAYS'] = (string)($_POST['LOG_CLEAR_DAYS'] ?? $c['LOG_CLEAR_DAYS']);
    if (!in_array($c['LOG_CLEAR_DAYS'], ['1', '5', '10', '30'], true)) fail('Clear log entries older than: choose 1, 5, 10 or 30 days');
    $c['ENABLED'] = $_POST['ENABLED'] ?? $c['ENABLED'];
    if (!in_array($c['ENABLED'], ['yes', 'no'], true)) fail('Enabled must be Yes or No');
    $c['LATE_START'] = $_POST['LATE_START'] ?? $c['LATE_START'];
    if (!in_array($c['LATE_START'], ['yes', 'no'], true)) fail('Late start must be Yes or No');
    $c['CHECK_FIRST'] = $_POST['CHECK_FIRST'] ?? $c['CHECK_FIRST'];
    if (!in_array($c['CHECK_FIRST'], ['yes', 'no'], true)) fail('Check the array first must be Yes or No');
    if ($c['CHECK_FIRST'] === 'yes' && $c['LATE_START'] !== 'yes') fail('Check the array first needs Late start set to Yes: the plugin starts the array itself');
    foreach (array_merge(['NOTIFY_FAIL', 'NOTIFY_WARN', 'NOTIFY_OK'], array_map(function ($e) { return 'NOTIFY_' . $e; }, array_keys(NOTIFY_EVENTS))) as $k) {
        $v = $_POST[$k] ?? $c[$k];
        $l = $v === '' ? [] : explode(',', $v);
        if (array_diff($l, CHANNELS)) fail('Notifications: choose from Browser, Email and Agents');
        $c[$k] = implode(',', array_values(array_intersect(CHANNELS, $l)));   /* known ones, in a fixed order */
    }
    foreach (NOTIFY_EVENTS as $e => $_) {
        $k = 'NOTIFY_' . $e . '_LEVEL';
        $v = $_POST[$k] ?? $c[$k];
        if (!in_array($v, LEVELS, true)) fail('Notifications: importance is Alert, Warning or Notice');
        $c[$k] = $v;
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
    [$host, $port] = form_addr('PAIR_HOST', 'PAIR_PORT', 'Enter the key server\'s host name or IP address under Key server first');
    $r = run_script('pair', $host, '--port', $port);
    echo json_encode($r + status());
    exit;
}

if ($action === 'renew') {
    $r = run_script('renew', '--background');   # waiting for approval goes on in the background
    $r['waiting'] = strpos($r['output'], 'Not renewed yet:') === 0;
    echo json_encode($r + status());
    exit;
}

if ($action === 'unpair') {
    echo json_encode(run_script('unpair') + status());
    exit;
}

if ($action === 'set-server') {
    [$host, $port] = form_addr('SERVER_HOST', 'SERVER_PORT');
    echo json_encode(run_script('set-server', $host, $port) + status());
    exit;
}

if ($action === 'check-server') {
    [$host, $port] = form_addr('SERVER_HOST', 'SERVER_PORT', 'Enter the key server\'s host name or IP address first');
    echo json_encode(run_script('check-server', $host, $port));
    exit;
}

if ($action === 'pair-confirm') {
    $code = trim($_POST['CODE'] ?? '');
    if (!preg_match('/^[A-Za-z0-9 -]{16,24}$/D', $code)) fail('Enter the 16-character code the key server shows');
    echo json_encode(confirm_pairing($code) + status());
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
    $again = $action !== 'fetch' && ($_POST['again'] ?? '') === '1';
    echo json_encode(($again ? run_script($action, '--again') : run_script($action)) + status());
    exit;
}

if ($action === 'cancel') {   /* stop a running fetch */
    echo json_encode(run_script('cancel') + status());
    exit;
}

fail('unknown action');
