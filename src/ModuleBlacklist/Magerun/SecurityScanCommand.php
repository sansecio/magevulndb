<?php

declare(strict_types=1);

namespace ModuleBlacklist\Magerun;

use ModuleBlacklist\AbstractSecurityScanCommand;

class SecurityScanCommand extends AbstractSecurityScanCommand
{
    protected const PLATFORM = 'm1';

    private $routeMap;

    protected function getModuleVersion(string $name, array $packages): string
    {
        return (string) (\Mage::getConfig()->getNode()->modules->{$name}->version ?? '');
    }

    protected function getModuleByRoute(string $frontName): string
    {
        if ($this->routeMap === null) {
            $this->routeMap = [];
            foreach (\Mage::getConfig()->getNode()->frontend->routers->asArray() as $router) {
                if (isset($router['args']['frontName'], $router['args']['module'])) {
                    $this->routeMap[strtolower($router['args']['frontName'])] = $router['args']['module'];
                }
            }
        }

        return $this->routeMap[strtolower($frontName)] ?? '';
    }
}
