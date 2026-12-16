<?php
// Runs tests/passkeys.php with line coverage (pcov or Xdebug) and writes tests/coverage.xml (Cobertura).
// Measured: the code that runs without Blesta. controllers/ and the *_controller.php files need Blesta's
// framework to run, so they are not counted; they only check the CSRF token and hand over to PasskeyService.
use SebastianBergmann\CodeCoverage\CodeCoverage;
use SebastianBergmann\CodeCoverage\Driver\Selector;
use SebastianBergmann\CodeCoverage\Filter;
use SebastianBergmann\CodeCoverage\Report\Cobertura;

require getenv('VENDORS') . '/autoload.php';
$root = getenv('PLUGIN');
$filter = new Filter();
foreach (array_merge(glob("$root/lib/*.php"), glob("$root/models/*.php"), ["$root/passkeys_plugin.php"]) as $file) {
    $filter->includeFile(realpath($file));
}
$coverage = new CodeCoverage((new Selector())->forLineCoverage($filter), $filter);
$coverage->start('passkeys');
register_shutdown_function(function () use ($coverage, $root) {
    $coverage->stop();
    file_put_contents("$root/tests/coverage.xml", (new Cobertura())->process($coverage));
    $lines = $coverage->getReport()->numberOfExecutableLines();
    $hit = $coverage->getReport()->numberOfExecutedLines();
    printf("line coverage: %d of %d lines, %.1f%%\n", $hit, $lines, 100 * $hit / max(1, $lines));
});
require __DIR__ . '/passkeys.php';
