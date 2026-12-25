<?php
// RMD PANEL API example for a PHP sales website (server-side only!).
//   putenv RMD_PANEL_URL=https://panel.example.com/ADMIN_PATH  (server panel; host panel: domain root only)
//   putenv RMD_API_KEY=rmd_...
// Never expose the API key to the browser.

function rmd_api(string $method, string $path, ?array $body = null, array $extra = []): array {
    $ch = curl_init(rtrim(getenv('RMD_PANEL_URL'), '/') . '/api/v1' . $path);
    $headers = array_merge(
        ['Authorization: Bearer ' . getenv('RMD_API_KEY'), 'Content-Type: application/json', 'X-RMD-Envelope: 1'],
        $extra
    );
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CUSTOMREQUEST  => $method,
        CURLOPT_HTTPHEADER     => $headers,
        CURLOPT_POSTFIELDS     => $body === null ? null : json_encode($body),
        CURLOPT_TIMEOUT        => 20,
    ]);
    $raw = curl_exec($ch);
    if ($raw === false) {
        throw new RuntimeException('panel unreachable: ' . curl_error($ch));
    }
    $json = json_decode($raw, true);
    if (empty($json['ok'])) {
        throw new RuntimeException(($json['error']['code'] ?? 'error') . ': ' . ($json['error']['message'] ?? $raw));
    }
    return $json['data'];
}

// After your site's payment succeeds, provision the subscription:
$client = rmd_api('POST', '/clients', [
    'username'     => 'web_' . bin2hex(random_bytes(4)),
    'days'         => 30,
    'client_limit' => 2,
]);
echo "لینک اشتراک: {$client['subscription_url']}\n";
echo "DNS اصلی: {$client['dns_primary']}  DNS فرعی: {$client['dns_secondary']}\n";
echo "رمز ثبت IP: {$client['ip_password']}\n";

// Webhook receiver (separate endpoint file): verify HMAC before trusting.
// $body = file_get_contents('php://input');
// parse_str(strtr($_SERVER['HTTP_X_RMD_SIGNATURE'] ?? '', ',', '&'), $parts);
// $t = $parts['t'] ?? '0';
// if (abs(time() - (int)$t) > 300) { http_response_code(401); exit; }
// $expected = hash_hmac('sha256', $t . '.' . $body, getenv('RMD_WEBHOOK_SECRET'));
// if (!hash_equals($expected, $parts['v1'] ?? '')) { http_response_code(401); exit; }
// $event = json_decode($body, true); // $event['event'], $event['data']
