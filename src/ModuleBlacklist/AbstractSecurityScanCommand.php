<?php

declare(strict_types=1);

namespace ModuleBlacklist;

use Closure;
use N98\Magento\Command\AbstractMagentoCommand;
use RuntimeException;
use Symfony\Component\Console\Formatter\OutputFormatter;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

abstract class AbstractSecurityScanCommand extends AbstractMagentoCommand
{
    abstract protected function getModuleVersion(string $name, array $packages): string;

    abstract protected function getModuleByRoute(string $frontName): string;

    protected function configure(): void
    {
        $this->setName('dev:module:security')
            ->setDescription('Check installed modules for known vulnerabilities');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $this->detectMagento($output);
        if (!$this->initMagento()) {
            return 2;
        }

        try {
            $feed = AdvisoryFeed::download(static::PLATFORM);
            $found = false;
            foreach ($feed->matches(Closure::fromCallable([$this, 'getModuleVersion'])) as [$module, $version, $advisory]) {
                $found = true;
                $output->writeln(sprintf(
                    '<error>Vulnerable module found: %s (%s, %s)</error>',
                    OutputFormatter::escape($module->module),
                    OutputFormatter::escape($version),
                    OutputFormatter::escape($advisory->id)
                ), OutputInterface::VERBOSITY_QUIET);
                $this->reportAdvisory($output, $advisory, $module->update_url ?? '');
            }

            foreach ($feed->routes() as [$frontName, $uri, $advisory]) {
                $name = $this->getModuleByRoute($frontName);
                if ($name === '') {
                    continue;
                }
                $output->writeln(sprintf(
                    '<comment>Potential vulnerable module found: %s (route match: %s)</comment>',
                    OutputFormatter::escape($name),
                    OutputFormatter::escape($uri)
                ), OutputInterface::VERBOSITY_QUIET);
                $output->writeln('Another module may share this route. Check the match manually.');
                $this->reportAdvisory($output, $advisory, '');
            }
        } catch (RuntimeException $error) {
            $output->writeln('<error>' . OutputFormatter::escape($error->getMessage()) . '</error>', OutputInterface::VERBOSITY_QUIET);
            return 2;
        }

        if (!$found) {
            $output->writeln('No known vulnerable modules detected.');
        }

        return $found ? 1 : 0;
    }

    private function reportAdvisory(OutputInterface $output, \stdClass $advisory, string $updateUrl): void
    {
        $fields = [
            'Advisory' => $advisory->title,
            'Affected' => $advisory->affected,
            'Severity' => $advisory->severity ?? '',
            'CVE' => $advisory->cve ?? '',
            'Known exploited' => !empty($advisory->known_exploited) ? 'yes' : '',
            'Reference' => $advisory->reference ?? '',
            'Credit' => $advisory->credit ?? '',
            'Update URL' => $updateUrl,
        ];
        foreach ($fields as $label => $value) {
            if ($value !== '') {
                $output->writeln("<comment>$label:</comment> " . OutputFormatter::escape($value));
            }
        }
        $output->writeln('');
    }
}
