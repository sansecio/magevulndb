<?php

declare(strict_types=1);

use ModuleBlacklist\AdvisoryFeed;

require_once 'app/Mage.php';
require_once __DIR__ . '/../AdvisoryFeed.php';
require_once __DIR__ . '/../VersionRange.php';

Mage::app();
$modules = Mage::getConfig()->getNode()->modules;
$installedVersion = static function (string $name) use ($modules): string {
    return (string) ($modules->{$name}->version ?? '');
};

$found = false;
try {
    foreach (AdvisoryFeed::download('m1')->matches($installedVersion) as [$module, $version, $advisory]) {
        $found = true;
        printf("%s %s: %s %s (affected: %s)\n", $module->module, $version, $advisory->id, $advisory->title, $advisory->affected);
        foreach ([$advisory->reference ?? '', $advisory->credit ?? '', $module->update_url ?? ''] as $detail) {
            if ($detail !== '') {
                echo $detail, PHP_EOL;
            }
        }
    }
} catch (RuntimeException $error) {
    fwrite(STDERR, $error->getMessage() . PHP_EOL);
    exit(2);
}

if (!$found) {
    echo 'No known vulnerable modules detected.', PHP_EOL;
}
exit($found ? 1 : 0);
