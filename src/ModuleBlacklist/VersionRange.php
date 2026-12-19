<?php

declare(strict_types=1);

namespace ModuleBlacklist;

use UnexpectedValueException;

/** The feed supports comparisons joined by comma (AND) and || (OR). */
final class VersionRange
{
    public static function matches(string $version, string $range): bool
    {
        if (trim($range) === '*') {
            return true;
        }

        $version = self::normalize($version);
        foreach (explode('||', $range) as $branch) {
            foreach (explode(',', $branch) as $term) {
                if (!preg_match('/^\s*(<=|>=|[<>=])?\s*(\d[\w.-]*)\s*$/', $term, $parts)) {
                    throw new UnexpectedValueException('Invalid version comparison in the MageVulnDB feed.');
                }
                if (!version_compare($version, self::normalize($parts[2]), $parts[1] ?: '=')) {
                    continue 2;
                }
            }
            return true;
        }

        return false;
    }

    private static function normalize(string $version): string
    {
        // Composer treats v1.2, 1.2.0 and 1.2.0.0 as the same release. Keep -pN after it.
        if (!preg_match('/^v?(\d+(?:\.\d+)*)(.*)$/i', trim($version), $parts)) {
            throw new UnexpectedValueException('Cannot compare installed module version: ' . $version);
        }
        $release = $parts[1];
        $suffix = strtolower($parts[2]);
        if (ltrim($suffix, '.-') === 'stable') {
            $suffix = '';
        }

        return $release . str_repeat('.0', max(0, 3 - substr_count($release, '.'))) . $suffix;
    }
}
