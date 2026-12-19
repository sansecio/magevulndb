<?php

declare(strict_types=1);

namespace ModuleBlacklist\Magerun2;

use Composer\InstalledVersions;
use Magento\Framework\Component\ComponentRegistrar;
use Magento\Framework\Module\ModuleListInterface;

class ModuleVersion
{
    /** @var ModuleListInterface */
    private $moduleList;

    /** @var ComponentRegistrar */
    private $componentRegistrar;

    public function __construct(ModuleListInterface $moduleList, ComponentRegistrar $componentRegistrar)
    {
        $this->moduleList = $moduleList;
        $this->componentRegistrar = $componentRegistrar;
    }

    /** @param string[] $packages */
    public function getModuleVersion(string $moduleName, array $packages = []): string
    {
        $path = $this->componentRegistrar->getPath('module', $moduleName);
        if ($path && is_readable($path . '/composer.json')) {
            $metadata = json_decode((string) file_get_contents($path . '/composer.json'));
            if (isset($metadata->version)) {
                return (string) $metadata->version;
            }
            if (isset($metadata->name)) {
                $packages = [$metadata->name];
            }
        }

        // Many packages omit the release version, and setup_version can lag behind it.
        if (class_exists(InstalledVersions::class)) {
            foreach ($packages as $package) {
                if (InstalledVersions::isInstalled($package)) {
                    $version = InstalledVersions::getPrettyVersion($package);
                    if ($version !== null) {
                        return $version;
                    }
                }
            }
        }

        return (string) ($this->moduleList->getOne($moduleName)['setup_version'] ?? '');
    }
}
