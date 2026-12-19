<?php

declare(strict_types=1);

namespace ModuleBlacklist;

use Generator;
use RuntimeException;
use UnexpectedValueException;

final class AdvisoryFeed
{
    private const URL = 'https://api.sansec.io/downloads/sigs/magevulndb.json';

    private $modules = [];
    private $unknown = [];

    public static function download(string $platform): self
    {
        $request = curl_init(self::URL);
        curl_setopt_array($request, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 15,
            CURLOPT_ENCODING => '',
            CURLOPT_USERAGENT => 'MageVulnDB/1',
        ]);
        $json = curl_exec($request);
        if ($json === false || curl_getinfo($request, CURLINFO_HTTP_CODE) !== 200) {
            throw new RuntimeException('Unable to download the MageVulnDB feed.');
        }

        return new self($platform, $json);
    }

    public function __construct(string $platform, string $json)
    {
        $feed = json_decode($json);
        $modules = $feed->{$platform} ?? null;
        if (($feed->format ?? null) !== 1 || !is_array($modules) || !$modules) {
            throw new UnexpectedValueException('Invalid or unsupported MageVulnDB feed.');
        }

        foreach ($modules as $module) {
            if (!is_string($module->module ?? null) || $module->module === ''
                || !is_array($module->advisories ?? null) || !$module->advisories
                || !is_array($module->composer ?? [])) {
                throw new UnexpectedValueException('Invalid module in the MageVulnDB feed.');
            }
            foreach ($module->advisories as $advisory) {
                if (!is_string($advisory->id ?? null) || !is_string($advisory->title ?? null)
                    || !is_string($advisory->affected ?? null) || trim($advisory->affected) === ''
                    || !is_array($advisory->uri ?? [])) {
                    throw new UnexpectedValueException('Invalid advisory in the MageVulnDB feed.');
                }
            }

            if ($module->module === '?') {
                $this->unknown = $module->advisories;
            } elseif (empty($module->unconfirmed) && ($module->version_scheme ?? null) !== 'nonstandard') {
                $this->modules[] = $module;
            }
        }
    }

    /** @param callable(string, string[]): string $installedVersion */
    public function matches(callable $installedVersion): Generator
    {
        foreach ($this->modules as $module) {
            $version = $installedVersion($module->module, $module->composer ?? []);
            if ($version === '') {
                continue;
            }
            foreach ($module->advisories as $advisory) {
                if (VersionRange::matches($version, $advisory->affected)) {
                    yield [$module, $version, $advisory];
                }
            }
        }
    }

    public function routes(): Generator
    {
        foreach ($this->unknown as $advisory) {
            foreach ($advisory->uri ?? [] as $uri) {
                $path = preg_replace('~^/*(?:index\.php/)?~i', '', $uri);
                $frontName = strtok($path, '/?');
                if ($frontName !== false) {
                    yield [$frontName, $uri, $advisory];
                }
            }
        }
    }
}
