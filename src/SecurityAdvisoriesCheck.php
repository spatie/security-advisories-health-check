<?php

namespace Spatie\SecurityAdvisoriesHealthCheck;

use Composer\InstalledVersions;
use Composer\Semver\Semver;
use GuzzleHttp\Client;
use GuzzleHttp\Exception\ServerException;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\App;
use Spatie\Health\Checks\Check;
use Spatie\Health\Checks\Result;
use Spatie\Packagist\PackagistClient;
use Spatie\Packagist\PackagistUrlGenerator;
use Throwable;

class SecurityAdvisoriesCheck extends Check
{
    /** @var array<string> */
    protected array $ignoredPackages = [];

    /** @var array<string> */
    protected array $ignoredAdvisoryIds = [];

    protected int $retryTimes = 5;

    protected int $gatewayExceptionCount = 0;

    protected ?Throwable $lastNonGatewayException = null;

    public PackagistClient $packagistClient;

    protected int $cacheResultsForMinutes = 0;

    /** @var array<string> */
    protected array $advisoryFieldsInMeta = [
        'title',
        'link',
        'cve',
        'severity',
        'affectedVersions',
        'reportedAt',
    ];

    public function __construct(?PackagistClient $packagistClient = null)
    {
        parent::__construct();

        $this->packagistClient = $packagistClient
            ?? new PackagistClient(new Client(), new PackagistUrlGenerator());
    }

    public function retryTimes(int $times): self
    {
        $this->retryTimes = $times;

        return $this;
    }

    public function cacheResultsForMinutes(int $minutes): self
    {
        $this->cacheResultsForMinutes = $minutes;

        return $this;
    }

    /**
     * @throws Throwable
     */
    public function run(): Result
    {
        $packages = $this->getInstalledPackages();

        try {
            $advisories = $this->retryGetAdvisories($packages)
                ->pipe(fn (Collection $advisories) => $this->removeIgnoredAdvisoryIds($advisories));
        } catch (Throwable $exception) {
            if ($this->allRetriesAreGatewayErrors()) {
                return Result::make('Packagist service could not be reached')->ok();
            }

            throw $this->lastNonGatewayException ?? $exception;
        }

        if ($advisories->isEmpty()) {
            return Result::make('No security vulnerability advisories found')->ok();
        }

        $packageNames = $advisories->keys()
            ->map(fn (string $packageName) => "`{$packageName}`")
            ->join(', ', ' and ');

        return Result::make()
            ->meta($this->advisoriesForMeta($advisories, $packages))
            ->failed("Security advisories found for {$packageNames}");
    }

    /**
     * Keep actionable fields and the matching version range to reduce stored metadata.
     *
     * @param  Collection<string, string>  $installedPackages
     */
    protected function advisoriesForMeta(Collection $advisories, Collection $installedPackages): array
    {
        $meta = [];

        foreach ($advisories as $packageName => $packageAdvisories) {
            $meta[$packageName] = [];

            foreach ($packageAdvisories as $advisory) {
                $advisory['affectedVersions'] = $this->affectedRangeOfInstalledVersion(
                    $advisory['affectedVersions'],
                    $installedPackages->get($packageName),
                );

                $meta[$packageName][] = collect($advisory)
                    ->only($this->advisoryFieldsInMeta)
                    ->reject(fn (mixed $value) => $value === null)
                    ->all();
            }
        }

        return $meta;
    }

    /**
     * @param  Collection<string, array<int, array>>  $advisories
     * @return Collection<string, array<int, array>>
     */
    protected function removeIgnoredAdvisoryIds(Collection $advisories): Collection
    {
        return $advisories
            ->map(fn (array $packageAdvisories) => array_values(array_filter(
                $packageAdvisories,
                fn (array $advisory) => ! in_array($advisory['advisoryId'] ?? null, $this->ignoredAdvisoryIds),
            )))
            ->filter(fn (array $packageAdvisories) => $packageAdvisories !== []);
    }

    protected function affectedRangeOfInstalledVersion(string $affectedVersions, ?string $installedVersion): string
    {
        if ($installedVersion === null) {
            return $affectedVersions;
        }

        return collect(preg_split('/\|\|?/', $affectedVersions))
            ->first(fn (string $range) => Semver::satisfies($installedVersion, $range))
            ?? $affectedVersions;
    }

    public function ignorePackage(string $packageName): self
    {
        $this->ignoredPackages[] = $packageName;

        return $this;
    }

    public function ignoredPackages(array $packageNames): self
    {
        foreach ($packageNames as $packageName) {
            $this->ignorePackage($packageName);
        }

        return $this;
    }

    public function ignoreAdvisoryId(string $advisoryId): self
    {
        $this->ignoredAdvisoryIds[] = $advisoryId;

        return $this;
    }

    public function ignoredAdvisoryIds(array $advisoryIds): self
    {
        foreach ($advisoryIds as $advisoryId) {
            $this->ignoreAdvisoryId($advisoryId);
        }

        return $this;
    }

    public function additionalAdvisoryFieldInMeta(string $field): self
    {
        $this->advisoryFieldsInMeta[] = $field;

        return $this;
    }

    public function additionalAdvisoryFieldsInMeta(array $fields): self
    {
        foreach ($fields as $field) {
            $this->additionalAdvisoryFieldInMeta($field);
        }

        return $this;
    }

    /**
     * @return Collection<string, string>
     */
    protected function getInstalledPackages(): Collection
    {
        return collect(InstalledVersions::getAllRawData()[0]['versions'])
            ->filter(fn (array $packageProperties) => isset($packageProperties['version']))
            ->filter(fn (array $packageProperties, string $packageName) => ! in_array($packageName, $this->ignoredPackages))
            ->mapWithKeys(function (array $packageProperties, string $packageName) {
                return [$packageName => $packageProperties['version']];
            });
    }

    /**
     * @return Collection<string>
     */
    protected function getAdvisories(Collection $packages): Collection
    {
        if ($this->cacheResultsForMinutes === 0) {
            return $this->fetchAdvisoriesFromApi($packages);
        }

        $cacheKey = $this->getCacheKey($packages);

        // Use Laravel's cache (resolved at runtime to avoid issues during register())
        $cache = App::make('cache.store');

        // Cache a plain array rather than a Collection: apps with `cache.serializable_classes`
        // set to `false` cannot unserialize objects, turning a cached Collection into a
        // __PHP_Incomplete_Class stub. Any non-array value is treated as a cache miss.
        $advisories = $cache->get($cacheKey);

        if (! is_array($advisories)) {
            $advisories = $this->fetchAdvisoriesFromApi($packages)->toArray();

            $cache->put($cacheKey, $advisories, $this->cacheResultsForMinutes * 60);
        }

        return collect($advisories);
    }

    protected function fetchAdvisoriesFromApi(Collection $packages): Collection
    {
        $advisories = $this
            ->packagistClient
            ->getAdvisoriesAffectingVersions($packages->toArray());

        return collect($advisories);
    }

    protected function getCacheKey(Collection $packages): string
    {
        return 'security-advisories:' . md5(
            $packages
                ->sortKeys()
                ->map(fn ($version, $name) => "{$name}:{$version}")
                ->implode('|')
        );
    }

    protected function allRetriesAreGatewayErrors(): bool
    {
        // Compare `$this->gatewayExceptionCount` with `retryTimes - 1` rather than `retryTimes`.
        // The `shouldRetry` callback is not executed on the final retry, so the last exception
        // in the retry loop does not increment `$this->gatewayExceptionCount`.

        return $this->gatewayExceptionCount === $this->retryTimes - 1;
    }

    /**
     * @throws Throwable
     */
    protected function retryGetAdvisories(Collection $packages): Collection
    {
        return retry(
            times: $this->retryTimes,
            callback: fn () => $this->getAdvisories($packages),
            sleepMilliseconds: 2 * 1000,
            when: fn ($exception) => $this->shouldRetry($exception)
        );
    }

    protected function shouldRetry($exception): bool
    {
        $isGatewayException = $exception instanceof ServerException
            && in_array($exception->getCode(), [502, 503, 504]);

        if ($isGatewayException) {
            $this->gatewayExceptionCount++;
        }

        $this->lastNonGatewayException = $isGatewayException
            ? $this->lastNonGatewayException
            : $exception;

        return true;
    }
}
