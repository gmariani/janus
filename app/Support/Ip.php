<?php

declare(strict_types=1);

namespace Janus\Support;

final class Ip
{
    public static function isIp(string $value): bool
    {
        return filter_var($value, FILTER_VALIDATE_IP) !== false;
    }

    public static function isV6(string $value): bool
    {
        return filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
    }

    /**
     * True only for globally routable addresses. Used to stop the server from
     * being pointed at its own network (SSRF) via a domain that resolves to
     * 127.0.0.1, 10.0.0.0/8, 169.254.169.254, etc.
     */
    public static function isPublic(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return false;
        }
        // Ranges PHP's filter does not cover.
        foreach (['100.64.0.0/10', '192.0.0.0/24', '198.18.0.0/15', '::ffff:0:0/96', '64:ff9b::/96', 'fc00::/7', 'fe80::/10'] as $cidr) {
            if (self::inCidr($ip, $cidr)) {
                return false;
            }
        }
        // 6to4 carries an IPv4 address in the 32 bits after the prefix. Google numbers
        // its internal servers this way: 2002:a5d:5847:… is 10.93.88.71.
        if (self::inCidr($ip, '2002::/16')) {
            return self::isPublic((string) inet_ntop(substr((string) inet_pton($ip), 2, 4)));
        }
        return true;
    }

    public static function inCidr(string $ip, string $cidr): bool
    {
        [$net, $bits] = array_pad(explode('/', $cidr, 2), 2, null);
        $ipBin = @inet_pton($ip);
        $netBin = @inet_pton((string) $net);
        if ($ipBin === false || $netBin === false || strlen($ipBin) !== strlen($netBin)) {
            return false;
        }
        $bits = $bits === null ? strlen($ipBin) * 8 : (int) $bits;
        $bytes = intdiv($bits, 8);
        if (strncmp($ipBin, $netBin, $bytes) !== 0) {
            return false;
        }
        $rem = $bits % 8;
        if ($rem === 0) {
            return true;
        }
        $mask = (0xFF << (8 - $rem)) & 0xFF;
        return (ord($ipBin[$bytes]) & $mask) === (ord($netBin[$bytes]) & $mask);
    }

    /**
     * 192.0.2.1 => 1.2.0.192.in-addr.arpa, IPv6 => nibble format under ip6.arpa
     */
    public static function arpa(string $ip): ?string
    {
        $bin = @inet_pton($ip);
        if ($bin === false) {
            return null;
        }
        if (strlen($bin) === 4) {
            return implode('.', array_reverse(explode('.', $ip))) . '.in-addr.arpa';
        }
        return implode('.', array_reverse(str_split(bin2hex($bin)))) . '.ip6.arpa';
    }
}
