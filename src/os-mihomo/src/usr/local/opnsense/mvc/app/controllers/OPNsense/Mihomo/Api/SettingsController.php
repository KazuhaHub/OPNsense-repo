<?php

/*
 * Copyright (C) 2026 Kazuha
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

namespace OPNsense\Mihomo\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

/**
 * Settings live in the plugin's own state directory rather than config.xml, so
 * the framework's model layer does not apply: this reads and writes that state
 * through the same backend entry point every other caller uses.
 */
class SettingsController extends ApiControllerBase
{
    private const STATE = '/var/db/os-mihomo';

    /* Fields the form owns. Anything absent keeps whatever is stored. */
    private const FLAGS = ['dns_fallback', 'router_dns', 'dns_override', 'ipv6', 'dns_hijack', 'dashboard_any',
                           'allow_lan', 'tcp_redirect'];
    private const CHOICES = ['dns_mode' => 'fake-ip', 'geo_source' => 'metacubex', 'device_mode' => 'off',
                             'tun_stack' => 'gvisor'];
    private const LISTS = ['dns_default', 'dns_nameserver', 'dns_proxy_nameserver', 'device_list', 'capture_interfaces'];
    /* Posted only when present, so an older page keeps the stored lists. */
    private const SCENE_SERVER_FIELDS = ['dns_scene_cn', 'dns_scene_global', 'dns_scene_bootstrap'];
    /* Sent as numbers rather than strings, because the backend distinguishes
       them: a port that arrives as "7890" fails its type check. */
    private const NUMBERS = ['mixed_port' => 7890, 'socks_port' => 7891, 'tun_mtu' => 1420];
    private const TEXTS = ['bind_address' => '127.0.0.1'];

    public function getAction(): array
    {
        $settings = $this->stored();
        unset($settings['secret'], $settings['subscription_url']);
        /* The switch is stored as the address the control API binds to, not as
           a flag of its own, so it has to be derived back. Without this the box
           renders unchecked however the setting actually stands, and turning it
           on looks like it did nothing. The test matches dashboardUrl(): any
           address that is not loopback is reachable. */
        $controller = (string)($settings['controller'] ?? '');
        $settings['dashboard_any'] = $controller !== '' && strpos($controller, '127.0.0.1:') !== 0;
        return [
            'settings' => $settings,
            /* The stored URL and secret are never sent to the browser; the form
               shows whether one exists so it can say "leave empty to keep". */
            'has_url' => ($this->stored()['subscription_url'] ?? '') !== '',
            'effective_dns' => $this->effectiveDns(),
            'overrides' => $this->fromStatus('overrides'),
            'policy_orphans' => $this->warnings('policy_orphans'),
            /* What the DNS scene route may name, as the last apply read it. */
            'proxy_groups' => $this->warnings('proxy_groups'),
            'presets' => $this->presets(),
            'dashboard' => $this->dashboardUrl(),
            'merge' => (string)@file_get_contents(self::STATE . '/merge.yaml'),
            'subscription' => (string)@file_get_contents(self::STATE . '/subscription.yaml'),
        ];
    }

    public function setAction(): array
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'error' => gettext('A POST is required.')];
        }
        $stored = $this->stored();
        $given = $this->request->getPost('settings');
        $given = is_array($given) ? $given : [];
        $payload = [
            'subscription_url' => !empty($given['clear_url']) ? ''
                : (trim((string)($given['subscription_url'] ?? '')) ?: ($stored['subscription_url'] ?? '')),
            'secret' => trim((string)($given['secret'] ?? '')) ?: ($stored['secret'] ?? ''),
            'device' => trim((string)($given['device'] ?? '')),
        ];
        foreach (self::FLAGS as $flag) {
            $payload[$flag] = !empty($given[$flag]);
        }
        foreach (self::CHOICES as $field => $fallback) {
            $payload[$field] = (string)($given[$field] ?? $fallback);
        }
        /* The DNS scope has no fallback: a page or script from before it
           existed, or any partial submission, keeps the stored scope instead
           of silently widening a captured router to every device. */
        if (isset($given['dns_scope'])) {
            $payload['dns_scope'] = (string)$given['dns_scope'];
        }
        /* Nor has the DNS scene: a page from before it existed keeps the
           stored scene, whose companion switches the backend checks. */
        if (isset($given['dns_scene'])) {
            $payload['dns_scene'] = (string)$given['dns_scene'];
        }
        if (isset($given['dns_scene_group'])) {
            $payload['dns_scene_group'] = (string)$given['dns_scene_group'];
        }
        /* Nor have the scene's server lists: a page or script that does not
           post them keeps the stored lists instead of clearing them. An empty
           posted field is an empty list, which means the scene's defaults. */
        foreach (self::SCENE_SERVER_FIELDS as $field) {
            if (isset($given[$field])) {
                $payload[$field] = array_values(preg_split('/[\s,]+/', (string)$given[$field], -1, PREG_SPLIT_NO_EMPTY));
            }
        }
        /* Nor has the declaration that captured devices get no IPv6: without
           the key the stored answer stands, and nothing stored means off. It
           is read strictly, because on is the less safe side: a posted "false"
           is off, and a value that is no boolean at all is passed through for
           the backend to refuse. */
        if (isset($given['ipv6_clients_restricted'])) {
            $restricted = filter_var($given['ipv6_clients_restricted'], FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
            $payload['ipv6_clients_restricted'] = $restricted ?? $given['ipv6_clients_restricted'];
        }
        /* Nor has blocking captured devices after an exit, read as strictly. */
        if (isset($given['exit_block'])) {
            $blocked = filter_var($given['exit_block'], FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
            $payload['exit_block'] = $blocked ?? $given['exit_block'];
        }
        /* Nor has the subscription schedule: a page or script that does not
           post it keeps the stored one, and nothing stored means off. The
           switch is read strictly, as above. An empty period is the default
           rather than zero, and one that is no whole number is passed through
           for the backend to refuse by name. */
        if (isset($given['sub_auto_update'])) {
            $automatic = filter_var($given['sub_auto_update'], FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
            $payload['sub_auto_update'] = $automatic ?? $given['sub_auto_update'];
        }
        if (isset($given['sub_update_hours'])) {
            $hours = is_scalar($given['sub_update_hours']) && !is_bool($given['sub_update_hours'])
                ? trim((string)$given['sub_update_hours']) : null;
            $payload['sub_update_hours'] = $hours === '' ? 24
                : ($hours !== null && preg_match('/^[0-9]{1,4}$/', $hours) ? (int)$hours : $given['sub_update_hours']);
        }
        foreach (self::LISTS as $field) {
            /* Commas and newlines both separate; an empty field inherits. */
            $payload[$field] = array_values(preg_split('/[\s,]+/', (string)($given[$field] ?? ''), -1, PREG_SPLIT_NO_EMPTY));
        }
        foreach (self::NUMBERS as $field => $fallback) {
            $value = trim((string)($given[$field] ?? ''));
            /* An empty box means the default rather than zero. A value that is
               not a number is passed through unchanged so the backend rejects
               it by name instead of it silently becoming the default. */
            $payload[$field] = $value === '' ? $fallback
                : (preg_match('/^[0-9]{1,5}$/', $value) ? (int)$value : $value);
        }
        foreach (self::TEXTS as $field => $fallback) {
            $payload[$field] = trim((string)($given[$field] ?? '')) ?: $fallback;
        }
        return $this->backend('set-settings', json_encode($payload));
    }

    public function saveMergeAction(): array
    {
        return $this->text('save-merge', 'merge');
    }

    public function saveSubscriptionAction(): array
    {
        return $this->text('save-config', 'subscription');
    }

    public function loadPresetAction(): array
    {
        $preset = (string)$this->request->getPost('preset', null, '');
        if (!preg_match('/^[a-z0-9-]+\.yaml$/', $preset)) {
            return ['status' => 'failed', 'error' => gettext('Invalid preset.')];
        }
        return $this->backend('load-preset', $preset);
    }

    private function text(string $command, string $field): array
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'error' => gettext('A POST is required.')];
        }
        return $this->backend($command, (string)$this->request->getPost($field, null, ''));
    }

    private function backend(string $command, string $payload): array
    {
        /* The backend reads its argument as a path, not as the value: a
           subscription is megabytes and would not survive a command line. */
        $staged = tempnam('/tmp', 'mihomo-api-');
        if ($staged === false || file_put_contents($staged, $payload) === false) {
            return ['status' => 'failed', 'error' => gettext('Unable to stage the configuration.')];
        }
        chmod($staged, 0600);
        try {
            $raw = (new Backend())->configdpRun('mihomo ' . $command, [$staged]);
        } finally {
            @unlink($staged);
        }
        $decoded = json_decode((string)$raw, true);
        if (!is_array($decoded)) {
            return ['status' => 'failed', 'error' => gettext('The backend did not answer.')];
        }
        return $decoded['ok'] ?? false
            ? ['status' => 'ok', 'warning' => $decoded['result']['warning'] ?? '']
            : ['status' => 'failed', 'error' => $decoded['error'] ?? gettext('Operation failed.')];
    }

    private function stored(): array
    {
        $raw = @file_get_contents(self::STATE . '/settings.json');
        $value = is_string($raw) ? json_decode($raw, true) : null;
        return is_array($value) ? $value : [];
    }

    private function fromStatus(string $key): array
    {
        $raw = @file_get_contents('/var/run/mihomo-status.json');
        $status = is_string($raw) ? json_decode($raw, true) : null;
        return is_array($status) && is_array($status[$key] ?? null) ? $status[$key] : [];
    }

    private function warnings(string $key): array
    {
        $raw = @file_get_contents(self::STATE . '/warnings.json');
        $value = is_string($raw) ? json_decode($raw, true) : null;
        return is_array($value) && is_array($value[$key] ?? null) ? array_values($value[$key]) : [];
    }

    private function presets(): array
    {
        $names = [];
        foreach (glob('/usr/local/share/mihomo/presets/*.yaml') ?: [] as $path) {
            $names[] = basename($path);
        }
        return $names;
    }

    /**
     * The upstreams actually in force, so an empty field can show what it
     * inherits. The dns block sits near the top of the rendered file, so the
     * scan stops as soon as it ends.
     */
    private function effectiveDns(): array
    {
        $wanted = ['default-nameserver' => [], 'nameserver' => [], 'proxy-server-nameserver' => []];
        $handle = @fopen(self::STATE . '/config.yaml', 'r');
        if ($handle === false) {
            return $wanted;
        }
        $inside = false;
        $key = null;
        while (($line = fgets($handle)) !== false) {
            $line = rtrim($line, "\r\n");
            if ($line === '' || $line[0] === '#') {
                continue;
            }
            if ($line[0] !== ' ') {
                if ($inside) {
                    break;
                }
                $inside = rtrim($line) === 'dns:';
                continue;
            }
            if (!$inside) {
                continue;
            }
            if (preg_match('/^  ([a-z0-9-]+):\s*(.*)$/', $line, $found)) {
                $key = array_key_exists($found[1], $wanted) ? $found[1] : null;
            } elseif ($key !== null && preg_match('/^  - (.+)$/', $line, $found)) {
                $wanted[$key][] = trim($found[1], " '\"");
            }
        }
        fclose($handle);
        return $wanted;
    }

    /**
     * Zashboard accepts address and secret from the fragment, which is never
     * sent to a server or a referrer. Empty while the control API is on
     * loopback, because no such link could reach it.
     */
    private function dashboardUrl(): string
    {
        $stored = $this->stored();
        $controller = (string)($stored['controller'] ?? '127.0.0.1:9090');
        $secret = (string)($stored['secret'] ?? '');
        if ($secret === '' || strpos($controller, '127.0.0.1:') === 0 || strpos($controller, ':') === false) {
            return '';
        }
        $port = substr($controller, strrpos($controller, ':') + 1);
        /* OPNsense has its own Request; it exposes headers, not Phalcon's helpers. */
        $host = (string)$this->request->getHeader('Host');
        $host = $host !== '' && $host[0] === '[' ? substr($host, 0, strpos($host, ']') + 1)
                                                 : preg_replace('/:[0-9]+$/', '', $host);
        if (!preg_match('/^[0-9]{1,5}$/', $port) || $host === '') {
            return '';
        }
        return 'http://' . $host . ':' . $port . '/ui/#/setup?hostname=' . rawurlencode(trim($host, '[]'))
            . '&port=' . rawurlencode($port) . '&secret=' . rawurlencode($secret);
    }
}
