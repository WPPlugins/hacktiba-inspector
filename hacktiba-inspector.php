<?php
/**
 * Plugin Name: Hacktiba Inspector
 * Description: Read-only inventory of installed plugins and known CVEs by installed version, without active scanning.
 * Version: 0.0.1
 * Requires at least: 6.5
 * Requires PHP: 8.2
 * Author: Hacktiba Labs
 * Text Domain: hacktiba-inspector
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * License: GPL-2.0-or-later
 */
if (!defined('ABSPATH')) { exit; }


// null = intervalo não interpretável; nunca considerar isso um resultado limpo.
function hacktiba_pinspect_valid_version($version) {
    return is_string($version) && strlen($version) <= 128 && preg_match('/^[0-9]+(?:\.[0-9]+)*(?:[._-]?(?:dev|alpha|a|beta|b|RC|rc|pl|p)[0-9]*)?$/D', $version);
}
function hacktiba_pinspect_range($version, $range) {
    if (!is_array($range) || !hacktiba_pinspect_valid_version($version)) return null;
    $has = false; $matches = true; $bounds = [];
    $ops = ['lt'=>'<','le'=>'<=','lte'=>'<=','gt'=>'>','ge'=>'>=','gte'=>'>=','eq'=>'==','ne'=>'!=','='=>'==','=='=>'==','<'=>'<','<='=>'<=','>'=>'>','>='=>'>='];
    foreach (['min','max'] as $side) {
        $op = $range[$side.'_operator'] ?? null;
        $bound = $range[$side.'_version'] ?? null;
        if (($op === null || $op === '') && ($bound === null || $bound === '')) continue;
        if (!is_string($op) || !isset($ops[$op]) || !hacktiba_pinspect_valid_version($bound)) return null;
        $symbol = $ops[$op];
        if (!in_array($symbol, $side === 'min' ? ['>','>=','==','!='] : ['<','<=','==','!='], true)) return null;
        if ($symbol !== '!=') $bounds[$side] = [$bound, $symbol];
        $has = true;
        $matches = $matches && version_compare($version, $bound, $ops[$op]);
    }
    if (isset($bounds['min'], $bounds['max'])) {
        [$lo,$lop] = $bounds['min']; [$hi,$hop] = $bounds['max'];
        $cmp = version_compare($lo, $hi);
        if ($cmp > 0 || ($cmp === 0 && ($lop === '>' || $hop === '<'))) return null;
        if (($lop === '==' && !version_compare($lo,$hi,$hop)) || ($hop === '==' && !version_compare($hi,$lo,$lop))) return null;
    }
    return $has ? $matches : null;
}
function hacktiba_pinspect_ids($v) {
    $values = [];
    foreach (['cve','name','id','link'] as $key) if (isset($v[$key]) && is_string($v[$key])) $values[] = $v[$key];
    foreach ((array)($v['source'] ?? []) as $key => $source) {
        if (is_string($key)) $values[] = $key;
        if (is_array($source)) foreach (['id','name','link','cve'] as $field) if (isset($source[$field]) && is_string($source[$field])) $values[] = $source[$field];
    }
    preg_match_all('/\bCVE-[0-9]{4}-[0-9]{4,12}\b/i', implode(' ', $values), $m);
    return array_values(array_unique(array_map('strtoupper', $m[0])));
}
/** Advisory titles are plain text, not HTML. The browser uses textContent. */
function hacktiba_pinspect_title($name, $fallback) {
    if (!is_string($name)) return $fallback;
    $text = substr($name, 0, 4000);
    for ($i = 0; $i < 3; $i++) {
        $decoded = html_entity_decode($text, ENT_QUOTES | ENT_HTML5 | ENT_SUBSTITUTE, 'UTF-8');
        if ($decoded === $text) break;
        $text = $decoded;
    }
    $text = wp_strip_all_tags($text);
    $text = preg_replace('/[\x00-\x1f\x7f]/', ' ', $text);
    $text = trim(wp_check_invalid_utf8(substr($text, 0, 500), true));
    return $text !== '' ? $text : $fallback;
}
function hacktiba_pinspect_evaluate($data, $version) {
    $hits = []; $known = []; $unknown = !hacktiba_pinspect_valid_version($version);
    if (!is_array($data) || !array_is_list($data) || count($data) > 5000) return new WP_Error('data', __('Invalid vulnerability list or limit exceeded.', 'hacktiba-inspector'));
    foreach ($data as $v) {
        if (!is_array($v) || !$v || array_is_list($v)) return new WP_Error('data', __('Invalid response from the external database.', 'hacktiba-inspector'));
        $ids = hacktiba_pinspect_ids($v);
        if (!$ids) continue; // An advisory without a CVE is outside the CVE-only inventory.
        if (count($ids) > 100) return new WP_Error('data', __('Invalid vulnerability list or limit exceeded.', 'hacktiba-inspector'));
        // Count every unique CVE independently of the installed version or affected range.
        foreach ($ids as $id) $known[$id] = true;
        $match = hacktiba_pinspect_range($version, $v['operator'] ?? null);
        if ($match === null) { $unknown = true; continue; }
        if (!$match) continue;
        $impact = is_array($v['impact'] ?? null) ? $v['impact'] : [];
        $cvss = is_array($impact['cvss'] ?? null) ? $impact['cvss'] : [];
        $score = $cvss['score'] ?? null;
        $score = is_numeric($score) && $score >= 0 && $score <= 10 ? (float)$score : null;
        $severity = $score === null ? 'Não informado' : ($score >= 9 ? 'Crítica' : ($score >= 7 ? 'Alta' : ($score >= 4 ? 'Média' : ($score > 0 ? 'Baixa' : 'Nenhuma'))));
        foreach ($ids as $id) {
            $item = ['cve'=>$id, 'title'=>hacktiba_pinspect_title($v['name'] ?? null, $id), 'score'=>$score, 'severity'=>$severity];
            if (!isset($hits[$id]) || ($score ?? -1) > ($hits[$id]['score'] ?? -1)) $hits[$id] = $item;
        }
    }
    $total = count($known);
    if ($total > 100000) return new WP_Error('data', __('Invalid vulnerability list or limit exceeded.', 'hacktiba-inspector'));
    $hits = array_values($hits);
    usort($hits, function($a,$b){return ($b['score'] ?? -1) <=> ($a['score'] ?? -1);});
    if (count($hits) > 200) { $hits = array_slice($hits, 0, 200); $unknown = true; }
    return ['hits'=>$hits,'incomplete'=>$unknown,'total_count'=>$total];
}
/** Validate the minimal, normalized cache schema before using it. */
function hacktiba_pinspect_cached_result($entry, $now) {
    if (!is_array($entry) || !is_int($entry['time'] ?? null) || $entry['time'] > $now || $entry['time'] <= $now - 6 * HOUR_IN_SECONDS || !is_bool($entry['incomplete'] ?? null) || !is_array($entry['hits'] ?? null) || !array_is_list($entry['hits']) || count($entry['hits']) > 200) return false;
    if (!is_int($entry['total_count'] ?? null) || $entry['total_count'] < count($entry['hits']) || $entry['total_count'] > 100000) return false;
    $seen = [];
    foreach ($entry['hits'] as $hit) {
        if (!is_array($hit) || !is_string($hit['cve'] ?? null) || !preg_match('/^CVE-[0-9]{4}-[0-9]{4,12}$/D', $hit['cve']) || !is_string($hit['title'] ?? null) || strlen($hit['title']) > 500 || !in_array($hit['severity'] ?? null, ['Não informado','Crítica','Alta','Média','Baixa','Nenhuma'], true) || !array_key_exists('score', $hit) || ($hit['score'] !== null && ((!is_int($hit['score']) && !is_float($hit['score'])) || !is_finite((float)$hit['score']) || $hit['score'] < 0 || $hit['score'] > 10))) return false;
        if (isset($seen[$hit['cve']])) return false;
        $seen[$hit['cve']] = true;
    }
    return true;
}
/** The provider identifies plugins by their directory link; slug is optional. */
function hacktiba_pinspect_parse_response($body, $slug, $version) {
    if (!is_array($body) || !array_key_exists('error', $body) || !in_array($body['error'], [0,1], true) || !array_key_exists('data', $body)) return new WP_Error('data',__('Invalid response from the external database.', 'hacktiba-inspector'));
    if ($body['error'] === 1) return new WP_Error('provider',__('No data available or request refused; coverage unknown.', 'hacktiba-inspector'));
    if ($body['data'] === null || $body['data'] === []) return new WP_Error('not_found',__('Plugin not found in the CVE database.', 'hacktiba-inspector'));
    $data = $body['data'];
    if (!is_array($data)) return new WP_Error('data',__('Invalid response from the external database.', 'hacktiba-inspector'));
    $identity = false;
    // The documented plugin identifier is data.plugin. Legacy slug is accepted.
    foreach (['plugin', 'slug'] as $field) {
        if (!array_key_exists($field, $data)) continue;
        if (!is_string($data[$field]) || $data[$field] !== $slug) return new WP_Error('identity',__('Database identifier does not match.', 'hacktiba-inspector'));
        $identity = true;
    }
    // A link is metadata, never a request target. Use only as a legacy fallback.
    if (!$identity && array_key_exists('link', $data)) {
        $link = $data['link'];
        if (!is_string($link) || !preg_match('~^https?://(?:www\.)?wordpress\.org/plugins/([a-z0-9_-]+)/?$~D', $link, $m) || $m[1] !== $slug) return new WP_Error('identity',__('Database identity link does not match.', 'hacktiba-inspector'));
        $identity = true;
    }
    if (!$identity) return new WP_Error('identity',__('Identity cannot be verified in the response.', 'hacktiba-inspector'));
    if (!array_key_exists('vulnerability', $data) || $data['vulnerability'] === null) return new WP_Error('no_data',__('No vulnerability list for this plugin.', 'hacktiba-inspector'));
    if (!is_array($data['vulnerability']) || count($data['vulnerability']) > 5000) return new WP_Error('data',__('Invalid vulnerability list or limit exceeded.', 'hacktiba-inspector'));
    return hacktiba_pinspect_evaluate($data['vulnerability'], $version);
}
function hacktiba_pinspect_fetch($slug, $version) {
    if (!hacktiba_pinspect_can_view()) return new WP_Error('forbidden',__('Not authorized.', 'hacktiba-inspector'));
    if (!is_string($slug) || !preg_match('/^[a-z0-9][a-z0-9_-]{0,199}$/D', $slug) || !hacktiba_pinspect_valid_version($version)) return new WP_Error('slug',__('Identity or version not recognized.', 'hacktiba-inspector'));
    $cache_key = 'hacktiba_pinspect_snapshot_cache';
    $key = hash('sha256', 'schema9|' . $slug . "|" . $version);
    $cache = get_transient($cache_key);
    if (!is_array($cache)) $cache = [];
    $now = time();
    if (hacktiba_pinspect_cached_result($cache[$key] ?? null, $now)) return $cache[$key];
    $lock = 'hacktiba_pinspect_fetch_lock';
    $previous = get_option($lock, false);
    if ((is_array($previous) && is_int($previous['time'] ?? null) && $previous['time'] < $now - 60) || (is_numeric($previous) && (int) $previous < $now - 60)) delete_option($lock);
    $owner = ['time'=>$now,'token'=>wp_generate_uuid4()];
    if (!add_option($lock, $owner, '', false)) return new WP_Error('busy',__('Another lookup is running. Reopen the panel later.', 'hacktiba-inspector'));
    try {
        // Reserve a slot before attempting HTTP. Persist across page loads and cache eviction.
        $rate_key = 'hacktiba_pinspect_rate_window';
        $now = time();
        $timestamps = get_option($rate_key, []);
        if (!is_array($timestamps) || count($timestamps) > 5) return new WP_Error('rate_storage',__('Rate limit storage unavailable. Lookup suspended.', 'hacktiba-inspector'));
        foreach ($timestamps as $stamp) {
            if (!is_int($stamp) || $stamp < 0 || $stamp > $now) return new WP_Error('rate_storage',__('Rate limit storage unavailable. Lookup suspended.', 'hacktiba-inspector'));
        }
        $timestamps = array_values(array_filter($timestamps, static function($stamp) use ($now) { return $stamp > $now - 60; }));
        if (count($timestamps) >= 5) return new WP_Error('rate',__('Limit of 5 lookups per minute reached. Waiting to resume.', 'hacktiba-inspector'), ['retry_after'=>max(1, 60 - ($now - min($timestamps)))]);
        $timestamps[] = $now;
        if (!update_option($rate_key, $timestamps, false)) return new WP_Error('rate_storage',__('Rate limit storage unavailable. Lookup suspended.', 'hacktiba-inspector'));
        $response = wp_safe_remote_get('https://www.wpvulnerability.net/plugin/'.rawurlencode($slug).'/', [
            'timeout'=>10,'redirection'=>0,'sslverify'=>true,'reject_unsafe_urls'=>true,'limit_response_size'=>2097152,
            'headers'=>['Accept'=>'application/json','Accept-Encoding'=>'identity'],'user-agent'=>'Hacktiba-Inspector/0.0.1', 'cookies'=>[]
        ]);
        if (is_wp_error($response)) return new WP_Error('network',__('External database connection failed.', 'hacktiba-inspector'));
        $http_status = (int) wp_remote_retrieve_response_code($response);
        if ($http_status !== 200) {
            $message = sprintf(
                /* translators: %d: HTTP status code returned by the external vulnerability database. */
                __('The external database returned HTTP %d.', 'hacktiba-inspector'),
                $http_status
            );
            return new WP_Error('http', $message);
        }
        $raw = wp_remote_retrieve_body($response);
        if (!is_string($raw) || strlen($raw) >= 2097152) return new WP_Error('limit',__('External response exceeds the limit.', 'hacktiba-inspector'));
        $shape = json_decode($raw, false, 64);
        if (json_last_error() !== JSON_ERROR_NONE || !($shape instanceof stdClass) || (isset($shape->data->vulnerability) && !is_array($shape->data->vulnerability))) {
            return new WP_Error('data',__('Invalid response from the external database.', 'hacktiba-inspector'));
        }
        $body = json_decode($raw, true, 64);
        $result = hacktiba_pinspect_parse_response($body, $slug, $version);
        if (is_wp_error($result)) return $result;
        $result['time'] = time();
        // Keep only normalized results, with bounded retention and size.
        $cache = get_transient($cache_key);
        if (!is_array($cache)) $cache = [];
        foreach ($cache as $id=>$entry) {
            if (!hacktiba_pinspect_cached_result($entry, time())) unset($cache[$id]);
        }
        $cache[$key] = $result;
        $cache = array_slice($cache, -128, 128, true);
        while (count($cache) > 1 && strlen(wp_json_encode($cache)) > 1048576) array_shift($cache);
        set_transient($cache_key, $cache, 6 * HOUR_IN_SECONDS);
        return $result;
    } finally {
        if (get_option($lock, false) === $owner) delete_option($lock);
    }
}
/** Private update sources are not reliably identifiable by a public slug. */
function hacktiba_pinspect_public_candidate($plugin, $slug) {
    $uri = $plugin['UpdateURI'] ?? '';
    if (!is_string($uri)) return false;
    if ($uri === '') return true;
    return in_array(rtrim($uri, '/'), [
        'https://wordpress.org/plugins/'.$slug,
        'https://w.org/plugin/'.$slug,
    ], true);
}
function hacktiba_pinspect_slug($file) {
    if ($file === 'hello.php') return 'hello-dolly';
    return strpos($file,'/') !== false ? explode('/',$file,2)[0] : basename($file,'.php');
}
/** Security catalog is indicative; general means all remaining inventory items. */
function hacktiba_pinspect_category($file, $plugin, $unique = true) {
    $slug = hacktiba_pinspect_slug($file);
    if (!$unique || !hacktiba_pinspect_public_candidate($plugin, $slug)) return 'general';
    $security = [
        'hacktiba-inspector', 'cloudflare', 'wordfence', 'wordfence-login-security', 'sucuri-scanner',
        'better-wp-security', 'all-in-one-wp-security-and-firewall', 'wp-2fa',
        'limit-login-attempts-reloaded', 'wpvulnerability', 'patchstack', 'ninjafirewall',
        'gotmls', 'security-ninja', 'two-factor', 'bulletproof-security', 'wp-activity-log',
        'wp-simple-firewall', 'defender-security', 'wp-cerber',
        'malcare-security', 'wps-hide-login', 'mini-orange-2-factor-authentication', 'ultimate-security',
        // Firewall and hardening.
        'sg-security', 'block-bad-queries', 'hide-my-wp', 'really-simple-ssl',
        'secupress', 'security-hardener', 'security-malware-firewall', 'wordsec',
        'sitefort',
        // Login protection and anti-bot.
        'login-lockdown', 'loginizer', 'melapress-login-security', 'change-wp-admin-login',
        'simple-cloudflare-turnstile',
        // Malware and vulnerability detection.
        'jetpack-protect', 'ninjascanner', 'antivirus',
    ];
    return in_array($slug, $security, true) ? 'security' : 'general';
}
function hacktiba_pinspect_can_view() {
    if (!is_user_logged_in()) return false;
    if (is_multisite()) {
        return is_super_admin() && current_user_can('manage_network_plugins');
    }
    $user = wp_get_current_user();
    return in_array('administrator', (array) $user->roles, true)
        && current_user_can('manage_options')
        && current_user_can('activate_plugins');
}
function hacktiba_pinspect_menu() {
    if (!hacktiba_pinspect_can_view() || (is_multisite() && !is_network_admin())) return;
    $hook = add_menu_page('Hacktiba Inspector','Hacktiba Inspector',is_multisite() ? 'manage_network_plugins' : 'manage_options','hacktiba-inspector','hacktiba_pinspect_page','dashicons-shield',81);
    add_action('load-'.$hook, function(){
        if (!hacktiba_pinspect_can_view() || (is_multisite() && !is_network_admin())) {
            wp_die(esc_html__('Not authorized.', 'hacktiba-inspector'), '', ['response'=>403]);
        }
        nocache_headers();
        wp_enqueue_style('hacktiba_pinspect-admin',plugins_url('inspector.css',__FILE__),[], '0.0.1-ui16');
        wp_enqueue_script('hacktiba_pinspect-admin',plugins_url('inspector.js',__FILE__),['wp-i18n'], '0.0.1-ui16', true);
        wp_set_script_translations('hacktiba_pinspect-admin', 'hacktiba-inspector');
    });
}
add_action('admin_menu','hacktiba_pinspect_menu');
add_action('network_admin_menu','hacktiba_pinspect_menu');
function hacktiba_pinspect_snapshot_ajax() {
    nocache_headers();
    if (!hacktiba_pinspect_can_view()) wp_send_json_error(__('Not authorized.', 'hacktiba-inspector'),403);
    $method = isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD'])
        ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : '';
    if ($method !== 'POST') {
        wp_send_json_error(__('Invalid method.', 'hacktiba-inspector'), 405);
    }
    // Check the raw byte limit before sanitizing; string offsets are zero-based.
    if (!isset($_POST['nonce']) || !is_string($_POST['nonce']) || isset($_POST['nonce'][64])
        || !wp_verify_nonce(sanitize_text_field(wp_unslash($_POST['nonce'])), 'hacktiba_pinspect_snapshot')) {
        wp_send_json_error(__('Invalid nonce.', 'hacktiba-inspector'), 403);
    }
    if (!isset($_POST['consent']) || !is_string($_POST['consent']) || sanitize_text_field(wp_unslash($_POST['consent'])) !== '1') wp_send_json_error(__('Consent required.', 'hacktiba-inspector'),400);
    require_once ABSPATH.'wp-admin/includes/plugin.php';
    $file = isset($_POST['plugin']) && is_string($_POST['plugin']) && !isset($_POST['plugin'][1024])
        ? sanitize_text_field(wp_unslash($_POST['plugin'])) : '';
    $plugins = get_plugins();
    if (!isset($plugins[$file])) wp_send_json_error(__('Plugin not installed.', 'hacktiba-inspector'),400);
    $version = $plugins[$file]['Version'];
    $slug = hacktiba_pinspect_slug($file);
    foreach ($plugins as $other=>$unused) {
        if ($other !== $file && hacktiba_pinspect_slug($other) === $slug) wp_send_json_error(__('Ambiguous identity: multiple plugins share the same slug.', 'hacktiba-inspector'));
    }
    if (!hacktiba_pinspect_valid_version($version)) wp_send_json_error(__('Version cannot be interpreted.', 'hacktiba-inspector'));
    if (!hacktiba_pinspect_public_candidate($plugins[$file], $slug)) wp_send_json_error(__('External update source: public identity not verified.', 'hacktiba-inspector'));
    $result = hacktiba_pinspect_fetch($slug, $version);
    if (is_wp_error($result)) {
        if ($result->get_error_code() === 'rate') {
            $retry = max(1, min(60, (int) ($result->get_error_data()['retry_after'] ?? 60)));
            header('Retry-After: ' . $retry);
            wp_send_json_error(['code'=>'rate', 'message'=>$result->get_error_message(), 'retry_after'=>$retry], 429);
        }
        wp_send_json_error(['code'=>$result->get_error_code(), 'message'=>$result->get_error_message()]);
    }
    $result['time'] = wp_date(get_option('date_format') . ' ' . get_option('time_format'), $result['time']);
    $result['version'] = $version;
    wp_send_json_success($result);
}
add_action('wp_ajax_hacktiba_pinspect_snapshot', 'hacktiba_pinspect_snapshot_ajax');
function hacktiba_pinspect_page(){
    if (!hacktiba_pinspect_can_view() || (is_multisite() && !is_network_admin())) wp_die(esc_html__('Not authorized.', 'hacktiba-inspector'), '', ['response'=>403]);
    nocache_headers();
    require_once ABSPATH.'wp-admin/includes/plugin.php';
    $plugins = get_plugins();
    uasort($plugins, static function($a, $b) { return strnatcasecmp($a['Name'], $b['Name']); });
    $slug_counts = [];
    foreach ($plugins as $file=>$p) {
        $slug = hacktiba_pinspect_slug($file);
        $slug_counts[$slug] = ($slug_counts[$slug] ?? 0) + 1;
    }
    $categories = [];
    $category_counts = ['general'=>0, 'security'=>0];
    $category_labels = ['general'=>__('General', 'hacktiba-inspector'), 'security'=>__('Security', 'hacktiba-inspector')];
    foreach ($plugins as $file=>$p) {
        $category = hacktiba_pinspect_category($file, $p, $slug_counts[hacktiba_pinspect_slug($file)] === 1);
        $categories[$file] = $category;
        $category_counts[$category]++;
    }
    ?>
    <div class="wrap" id="hacktiba_pinspect" data-nonce="<?php echo esc_attr(wp_create_nonce('hacktiba_pinspect_snapshot')); ?>" data-ajax="<?php echo esc_url(admin_url('admin-ajax.php')); ?>">
      <header class="hpi-header">
        <p class="hpi-brand">HACKTIBA LABS <span>v0.0.1</span></p>
        <h1>Hacktiba Inspector</h1>
      </header>
      <section class="hpi-panel" aria-labelledby="hpi-summary-title">
        <h2 id="hpi-summary-title" class="screen-reader-text"><?php esc_html_e('Inventory overview', 'hacktiba-inspector'); ?></h2>
        <dl class="hacktiba-summary hpi-primary-summary">
        <?php foreach (['general'=>__('General plugins', 'hacktiba-inspector'), 'general-affected'=>__('General plugins with CVE', 'hacktiba-inspector'), 'security'=>__('Security plugins', 'hacktiba-inspector'), 'security-affected'=>__('Security plugins with CVE', 'hacktiba-inspector')] as $id=>$label): ?>
          <div class="hacktiba-stat hpi-stat-<?php echo esc_attr($id); ?>"><dt><?php echo esc_html($label); ?></dt><dd id="hacktiba_pinspect-<?php echo esc_attr($id); ?>"><?php echo esc_html((string)($category_counts[$id] ?? 0)); ?></dd></div>
        <?php endforeach; ?>
        </dl>
        <p class="hpi-muted hpi-summary-note"><?php esc_html_e('Security by catalog; others general. Current CVEs from completed lookups.', 'hacktiba-inspector'); ?></p>
      </section>
      <section class="hpi-panel" aria-labelledby="hpi-privacy-title">
        <h2 id="hpi-privacy-title"><?php esc_html_e('Source and privacy', 'hacktiba-inspector'); ?></h2>
        <p><?php esc_html_e('WPVulnerability receives slugs (including private ones) and IP after consent. Cache: 6 hours.', 'hacktiba-inspector'); ?> <?php esc_html_e('Privacy: README.', 'hacktiba-inspector'); ?></p>
        <div class="hpi-consent"><input type="checkbox" id="hacktiba_pinspect-consent" aria-describedby="hpi-consent-help" disabled><label for="hacktiba_pinspect-consent"><?php esc_html_e('I authorize external lookups for the displayed plugins.', 'hacktiba-inspector'); ?></label></div>
        <p id="hpi-consent-help" class="hpi-muted"><?php esc_html_e('Navigation and filters check pending items. Uncheck to stop new lookups; the current one may finish.', 'hacktiba-inspector'); ?></p>
        <p id="hacktiba_pinspect-progress" role="status" aria-live="polite" aria-atomic="true"><?php esc_html_e('Local inventory available. CVE lookups awaiting consent.', 'hacktiba-inspector'); ?></p>
        <noscript><p><?php esc_html_e('JavaScript is disabled. Local inventory remains available; pagination and external lookups require JavaScript.', 'hacktiba-inspector'); ?></p></noscript>
      </section>
      <section class="hpi-panel" aria-labelledby="hpi-inventory-title">
        <h2 id="hpi-inventory-title" tabindex="-1"><?php esc_html_e('Installed plugins', 'hacktiba-inspector'); ?></h2>
        <div id="hpi-controls" class="hpi-controls" hidden>
          <div><label for="hpi-search"><?php esc_html_e('Search plugins', 'hacktiba-inspector'); ?></label><input type="search" id="hpi-search" maxlength="200" aria-controls="hpi-list"></div>
          <div><label for="hpi-category"><?php esc_html_e('Category', 'hacktiba-inspector'); ?></label><select id="hpi-category" aria-controls="hpi-list"><option value="all"><?php esc_html_e('All', 'hacktiba-inspector'); ?></option><?php foreach ($category_labels as $key=>$label): ?><option value="<?php echo esc_attr($key); ?>"><?php echo esc_html($label); ?></option><?php endforeach; ?></select></div>
          <div><label for="hpi-size"><?php esc_html_e('Items per page', 'hacktiba-inspector'); ?></label><select id="hpi-size" aria-controls="hpi-list"><option value="10">10</option><option value="25">25</option><option value="50">50</option></select></div>
        </div>
        <nav id="hpi-pagination" class="hpi-pagination" aria-label="<?php esc_attr_e('Plugin pagination', 'hacktiba-inspector'); ?>" hidden>
          <p id="hpi-page-info" role="status" aria-live="polite" aria-atomic="true"></p>
          <div class="hpi-page-buttons"><button type="button" class="button" id="hpi-prev" aria-controls="hpi-list"><?php esc_html_e('Previous', 'hacktiba-inspector'); ?></button><button type="button" class="button" id="hpi-next" aria-controls="hpi-list"><?php esc_html_e('Next', 'hacktiba-inspector'); ?></button></div>
        </nav>
        <p id="hpi-empty" hidden><?php esc_html_e('No plugins match your search.', 'hacktiba-inspector'); ?></p>
        <ul id="hpi-list" class="hpi-list">
        <?php foreach ($plugins as $file=>$p): ?>
          <li class="hpi-item" data-plugin="<?php echo esc_attr($file); ?>" data-category="<?php echo esc_attr($categories[$file]); ?>">
            <div class="hpi-identity"><div class="hpi-item-name"><h3><?php echo esc_html($p['Name']); ?></h3><span class="hpi-slug"><?php echo esc_html(hacktiba_pinspect_slug($file)); ?></span></div>
            <p class="hpi-category-label"><?php echo esc_html($category_labels[$categories[$file]]); ?></p><dl class="hpi-meta"><div><dt><?php esc_html_e('Installed version', 'hacktiba-inspector'); ?></dt><dd class="hacktiba_pinspect-version"><?php echo esc_html($p['Version']); ?></dd></div><div><dt><?php esc_html_e('Activation', 'hacktiba-inspector'); ?></dt><dd><?php echo esc_html(is_multisite() ? (is_plugin_active_for_network($file) ? __('Network active', 'hacktiba-inspector') : __('Not network active', 'hacktiba-inspector')) : (is_plugin_active($file) ? __('Active', 'hacktiba-inspector') : __('Inactive', 'hacktiba-inspector'))); ?></dd></div></dl></div>
            <div class="hpi-result"><h4 class="hpi-result-heading"><?php esc_html_e('Current CVEs', 'hacktiba-inspector'); ?></h4><span class="hpi-status hacktiba_pinspect-status" data-state="pending"><?php esc_html_e('Not checked', 'hacktiba-inspector'); ?></span><div class="hacktiba_pinspect-cves"></div></div>
            <dl class="hpi-history"><div><dt><?php esc_html_e('Total Known CVEs (All Versions)', 'hacktiba-inspector'); ?></dt><dd class="hpi-total" data-kind="text" aria-describedby="hpi-total-help"><?php esc_html_e('Awaiting lookup', 'hacktiba-inspector'); ?></dd></div></dl>
          </li>
        <?php endforeach; ?>
        </ul>
        <p id="hpi-total-help" class="hpi-muted"><?php esc_html_e('Total: unique CVEs from the source, including current ones.', 'hacktiba-inspector'); ?></p>
        <p class="hpi-muted"><?php esc_html_e('Slug and version matching. No CVE does not mean secure.', 'hacktiba-inspector'); ?></p>
      </section>
    </div>
    <?php
}
