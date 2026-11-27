<?php

declare(strict_types=1);

namespace Janus\Rdap;

use Janus\Support\Cache;
use Janus\Support\HttpClient;

/**
 * Asks the Regional Internet Registry that holds an IP address (ARIN, RIPE,
 * APNIC, LACNIC, AFRINIC) who the network belongs to and where to report abuse.
 */
final class RdapClient
{
    private const ACCEPT = ['Accept: application/rdap+json, application/json;q=0.9'];

    public function __construct(
        private readonly HttpClient $http,
        private readonly Cache $cache,
        private readonly RdapBootstrap $bootstrap,
    ) {
    }

    /**
     * @return array{status:int,url:?string,data:?array,error:?string}
     */
    public function ip(string $ip): array
    {
        $base = $this->bootstrap->forIp($ip);
        if ($base === null) {
            return ['status' => 0, 'url' => null, 'data' => null, 'error' => 'No RDAP server for this address'];
        }
        return $this->fetch($base . 'ip/' . rawurlencode($ip), 86400);
    }

    /**
     * @return array{status:int,url:?string,data:?array,error:?string}
     */
    private function fetch(string $url, int $ttl, float $timeout = 6.0): array
    {
        $key = 'rdap:' . $url;
        if (is_array($cached = $this->cache->get($key))) {
            return $cached;
        }

        $response = $this->http->get($url, self::ACCEPT, $timeout);
        $result = [
            'status' => $response->status,
            'url' => $response->url,
            'data' => $response->ok() ? $response->json() : null,
            'error' => $response->error ?? ($response->ok() ? null : "HTTP {$response->status}"),
        ];
        // Only cache real answers; timeouts and 5xx should be retried next time.
        if ($response->status === 200 || $response->status === 404) {
            $this->cache->set($key, $result, $ttl);
        }
        return $result;
    }
}
