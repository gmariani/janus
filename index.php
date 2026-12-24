<?php

declare(strict_types=1);

/*
 * Page shell. The React app parses the pasted or dropped email in the browser;
 * only relay addresses go to api.php, to be located. Server code lives in app/,
 * front-end source in frontend/.
 */

// PHP's built-in dev server (`npm run serve`) uses this file as its router:
// let it serve real files (api.php, build/…) itself.
if (PHP_SAPI === 'cli-server') {
    $file = $_SERVER['DOCUMENT_ROOT'] . rawurldecode((string) strtok((string) $_SERVER['REQUEST_URI'], '?'));
    if (is_file($file) && realpath($file) !== __FILE__) {
        return false;
    }
}

$config = require __DIR__ . '/app/bootstrap.php';

use Janus\Http\ApiGuard;
use Janus\Http\Vite;

$base = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/')), '/') . '/';

$boot = [
    'token' => (new ApiGuard($config))->issueToken(),
    'base' => $base,
    'api' => $base . 'api.php',
    'mapsKey' => $config->googleMapsKey,
    'mapsMapId' => $config->googleMapsMapId,
    'inspectorUrl' => $config->domainInspectorUrl,
    'chimeraUrl' => $config->chimeraUrl,
];

header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: strict-origin-when-cross-origin');
header('X-Frame-Options: SAMEORIGIN');

$e = static fn (?string $value): string => htmlspecialchars((string) $value, ENT_QUOTES);
$usesDbIp = is_file($config->geoCityDb) && str_contains(basename($config->geoCityDb), 'dbip');
// The ad unit is mariani.life's own: copies of the site elsewhere (and local development) show none.
$showAd = in_array(strtolower(explode(':', (string) ($_SERVER['HTTP_HOST'] ?? ''))[0]), ['mariani.life', 'www.mariani.life'], true);
// Written by `npm run build` (vite.config.ts); absent while developing against the Vite dev server.
$builtFile = __DIR__ . '/build/built.txt';
$builtOn = is_file($builtFile) ? trim((string) file_get_contents($builtFile)) : null;
?>
<!doctype html>
<html lang="en" data-bs-theme="dark">

<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>.janus</title>
    <meta name="description" content="Paste an email or drop an .eml/.msg file to see the path it took, whether each hop was encrypted, SPF/DKIM/DMARC results and what every header means.">
    <meta name="author" content="Gabriel Mariani - mariani.life">
    <link rel="icon" type="image/svg+xml" href="<?= $e($base) ?>images/janus.svg">
    <link rel="icon" type="image/png" sizes="16x16" href="<?= $e($base) ?>images/janus_16.png">
    <link rel="icon" type="image/png" sizes="32x32" href="<?= $e($base) ?>images/janus_32.png">
    <link rel="icon" type="image/png" sizes="48x48" href="<?= $e($base) ?>images/janus_48.png">
    <link rel="apple-touch-icon" href="<?= $e($base) ?>images/janus_128.png">
    <?php if ($config->googleAnalyticsId) { ?>
        <!-- Google tag, as Google's console gives it: its settings (which property, page views) live in the tag, not here. -->
        <script async src="https://www.googletagmanager.com/gtm.js?id=<?= $e(rawurlencode($config->googleAnalyticsId)) ?>"></script>
        <script>
            window.dataLayer = window.dataLayer || [];

            function gtag() {
                dataLayer.push(arguments);
            }
            gtag('js', new Date());
        </script>
    <?php } ?>
    <script>
        window.__EMAIL_ANALYZER__ = <?= json_encode($boot, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_SLASHES) ?>;
    </script>
    <?= (new Vite($config, $base))->tags() ?>

</head>

<body class="page">
    <div id="root"></div>

    <?php if ($showAd) { ?>
    <!--
        The ad's place, drawn as a dashed outline until an ad fills it (blocked or
        unfilled ads leave the outline). The outline is its own element, sharing a grid
        cell with the ad, because AdSense writes min-height: 0 !important onto the ad's
        containers. The class names avoid the word "ad" so blockers' element-hiding
        rules don't remove the outline too.
    -->
    <div class="frame frame-slot frame-slot--empty" id="frame-slot">
        <div class="frame-slot-outline" aria-hidden="true">Ad space</div>
        <script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-pub-4393629565174725" crossorigin="anonymous"></script>
        <!-- DNS Lookup Footer -->
        <ins class="adsbygoogle" style="display:block" data-ad-client="ca-pub-4393629565174725" data-ad-slot="4188568892" data-ad-format="auto" data-full-width-responsive="true"></ins>
        <script>
            (adsbygoogle = window.adsbygoogle || []).push({});
            (function() {
                var slot = document.getElementById('frame-slot');
                var ins = slot.querySelector('ins');
                var check = function() {
                    if (ins.getAttribute('data-ad-status') === 'filled' && ins.offsetHeight > 0) {
                        slot.classList.remove('frame-slot--empty');
                        observer.disconnect();
                    }
                };
                var observer = new MutationObserver(check);
                observer.observe(ins, {
                    attributes: true,
                    attributeFilter: ['data-ad-status']
                });
                check();
            })();
        </script>
    </div>
    <?php } ?>

    <!-- The frame's last rows, as on the other utilities: what's sent where, then who made it. -->
    <div class="frame footer-notes">
        <p>
            Your email is read entirely in your browser and is never uploaded. Only the IP addresses and host names of the
            servers it passed through are sent to this site, to look up their location and reverse DNS.
        </p>
        <p>
            Headers describe what each server <em>said</em> happened. Everything below the first server you trust can be forged by the sender.
        </p>
        <?php if ($config->ipinfoToken || $usesDbIp) { ?>
            <p>
                <?php if ($config->ipinfoToken) { ?>IP data powered by <a href="https://ipinfo.io" target="_blank" rel="noopener">IPinfo</a><?= $usesDbIp ? ' and ' : '.' ?><?php } ?>
                <?php if ($usesDbIp) { ?><a href="https://db-ip.com" target="_blank" rel="noopener">IP Geolocation by DB-IP</a>.<?php } ?>
            </p>
        <?php } ?>
    </div>
    <footer class="frame frame-footer">
        <span>© <?= date('Y') ?> Gabriel Mariani</span>
        <?php if ($builtOn) { ?>
            <span>Last built on: <?= $e($builtOn) ?></span>
        <?php } ?>
    </footer>
</body>

</html>
