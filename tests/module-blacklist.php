<?php

declare(strict_types=1);

use ModuleBlacklist\AdvisoryFeed;
use ModuleBlacklist\VersionRange;

require_once __DIR__ . '/../src/ModuleBlacklist/AdvisoryFeed.php';
require_once __DIR__ . '/../src/ModuleBlacklist/VersionRange.php';

$branches = '>=1.0,<1.7.9 || >=1.8.0,<1.8.2';
foreach ([
    ['0.9', $branches, false],
    ['1.0.0', $branches, true],
    ['1.7.9', $branches, false],
    ['1.8.0', $branches, true],
    ['v1.8.2', $branches, false],
    ['1.2.3', '> 1, <= 1.2.3', true],
    ['1.2.3', '>1.2.3', false],
    ['1.2', '=1.2.0', true],
    ['1.2.3', '1.2.3', true],
    ['2.0.5', '<2.0.5-p1', true],
    ['2.0.5-p1', '<2.0.5-p2', true],
    ['2.0.5-p2', '<2.0.5-p2', false],
    ['2.0.5-p2', '<2.0.5.1', true],
] as [$version, $range, $expected]) {
    if (VersionRange::matches($version, $range) !== $expected) {
        throw new RuntimeException("Wrong result for $version against $range");
    }
}

$issue = ['id' => 'MVD-2026-0001', 'title' => 'All releases', 'affected' => '*'];
$module = ['module' => 'Example_Store', 'composer' => ['example/store'], 'advisories' => [
    $issue,
    ['id' => 'MVD-2026-0002', 'title' => 'Two branches', 'affected' => $branches],
    ['id' => 'MVD-2026-0003', 'title' => 'Already fixed', 'affected' => '<1.8.0'],
]];
$json = json_encode(['format' => 1, 'm1' => [
    ['module' => '?', 'advisories' => [['uri' => ['/index.php/cart/add', '/checkout/pay']] + $issue]],
], 'm2' => [
    $module,
    ['module' => 'Absent'] + $module,
    ['module' => 'Unverified', 'unconfirmed' => true] + $module,
    ['module' => 'Unversioned', 'version_scheme' => 'nonstandard'] + $module,
]]);
$versions = static function (string $name, array $packages): string {
    return $name === 'Absent' ? '' : (['example/store' => '1.8.1'][$packages[0]] ?? '');
};
$found = [];
foreach ((new AdvisoryFeed('m2', $json))->matches($versions) as [$installed, $version, $advisory]) {
    $found[] = [$installed->module, $version, $advisory->id];
}
if ($found !== [['Example_Store', '1.8.1', 'MVD-2026-0001'], ['Example_Store', '1.8.1', 'MVD-2026-0002']]) {
    throw new RuntimeException('Wrong advisory matches: ' . json_encode($found));
}
$routes = iterator_to_array((new AdvisoryFeed('m1', $json))->routes());
if (array_column($routes, 0) !== ['cart', 'checkout']) {
    throw new RuntimeException('Missing or incorrect front names');
}

foreach (['not JSON', '{"format":2,"m1":[{}]}', '{"format":1,"m2":[{}]}', '{"format":1,"m1":[]}',
    '{"format":1,"m1":[{"module":"Example","advisories":[{}]}]}'] as $invalid) {
    try {
        new AdvisoryFeed('m1', $invalid);
    } catch (UnexpectedValueException $error) {
        continue;
    }
    throw new RuntimeException('Accepted a broken feed: ' . $invalid);
}

echo "ModuleBlacklist checks passed.\n";
