<?php

declare(strict_types=1);

namespace ModuleBlacklist\Magerun2;

use Magento\Framework\App\ObjectManager;
use Magento\Framework\App\Route\ConfigInterface;
use Magento\Framework\App\State;
use ModuleBlacklist\AbstractSecurityScanCommand;

class SecurityScanCommand extends AbstractSecurityScanCommand
{
    protected const PLATFORM = 'm2';

    private $moduleVersion;

    protected function getModuleVersion(string $name, array $packages): string
    {
        if ($this->moduleVersion === null) {
            $this->moduleVersion = ObjectManager::getInstance()->get(ModuleVersion::class);
        }

        return $this->moduleVersion->getModuleVersion($name, $packages);
    }

    protected function getModuleByRoute(string $frontName): string
    {
        $manager = ObjectManager::getInstance();
        $modules = $manager->get(State::class)->emulateAreaCode('frontend', function () use ($manager, $frontName) {
            return $manager->get(ConfigInterface::class)->getModulesByFrontName($frontName);
        });

        return $modules[0] ?? '';
    }
}
