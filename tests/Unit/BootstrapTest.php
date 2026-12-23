<?php

declare(strict_types=1);

namespace JwtAuth\Tests\Unit;

use PHPUnit\Framework\TestCase;

/**
 * What jwt-auth.php assumes about its dependencies, which nothing else in the suite loads.
 */
final class BootstrapTest extends TestCase
{
    /**
     * plugin-update-checker puts its major version in its namespace. When Dependabot moved the
     * library to v6 the entrypoint still named v5, which is a fatal error on every request of a
     * release-zip install, and PHPStan ignores this library's symbols.
     */
    public function testTheUpdateCheckerNamedByTheEntrypointIsInstalled(): void
    {
        $entrypoint = (string) file_get_contents(dirname(__DIR__, 2) . '/jwt-auth.php');

        self::assertSame(1, preg_match('/\\\\(YahnisElsts\\\\PluginUpdateChecker\\\\v\d+\\\\PucFactory)::/', $entrypoint, $m));
        self::assertTrue(class_exists($m[1]), "{$m[1]} is not in the installed plugin-update-checker");
    }

    /** The published package must not claim to replace anything in the site that installs it. */
    public function testThePackageReplacesNothing(): void
    {
        $package = json_decode((string) file_get_contents(dirname(__DIR__, 2) . '/composer.json'), true);

        self::assertSame('avunu/jwt-auth', $package['name']);
        self::assertArrayNotHasKey('replace', $package);
    }
}
