# A Laravel Health check to security advisories for PHP packages

[![Latest Version on Packagist](https://img.shields.io/packagist/v/spatie/security-advisories-health-check.svg?style=flat-square)](https://packagist.org/packages/spatie/security-advisories-health-check)
[![Total Downloads](https://img.shields.io/packagist/dt/spatie/security-advisories-health-check.svg?style=flat-square)](https://packagist.org/packages/spatie/security-advisories-health-check)

This package contains a [Laravel Health](https://spatie.be/docs/laravel-health) check that can report any known security issues with the installed PHP packages in your application.

The security advisories are fetched from Packagist and are sourced from GitHub and other sources.

## Usage

You can register this check, typically this happens in a service provider:

```php
use Spatie\Health\Facades\Health;
use Spatie\SecurityAdvisoriesHealthCheck\SecurityAdvisoriesCheck;

Health::checks([
    SecurityAdvisoriesCheck::new()->retryTimes(5),
]);
```

## Caching

By default, this package will make an HTTP request to Packagist every time the health check runs. To reduce API calls and improve performance, you can enable caching by calling `cacheResultsForMinutes()`:

```php
use Spatie\Health\Facades\Health;
use Spatie\SecurityAdvisoriesHealthCheck\SecurityAdvisoriesCheck;

Health::checks([
    SecurityAdvisoriesCheck::new()
        ->retryTimes(5)
        ->cacheResultsForMinutes(60),     // Enables caching for 1 hour
]);
```

The package uses Laravel's default cache driver.

### Configuration Options

```php
SecurityAdvisoriesCheck::new()
    ->retryTimes(3)                     // Number of retry attempts on failure
    ->cacheResultsForMinutes(120)       // Cache duration in minutes
    ->ignorePackage('vendor/package')   // Ignore specific packages
    ->ignoredPackages([                 // Ignore multiple packages
        'vendor/package1',
        'vendor/package2'
    ]);
```

### Ignoring specific advisories

After assessing that an advisory does not affect your application, you can ignore it by its Packagist advisory ID. Other advisories for the same package will still be reported:

```php
SecurityAdvisoriesCheck::new()
    ->ignoreAdvisoryId('PKSA-xxxx-xxxx-xxxx')  // Ignore a single advisory
    ->ignoredAdvisoryIds([                  // Add more advisories to ignore
        'PKSA-yyyy-yyyy-yyyy',
        'PKSA-zzzz-zzzz-zzzz',
    ]);
```

Both methods add to the same ignore list. Replace these placeholders with the `advisoryId` values from [Packagist's security advisories API](https://packagist.org/apidoc#list-security-advisories), which use the `PKSA-xxxx-xxxx-xxxx` format, not CVE or GHSA identifiers.

Ignoring an advisory only excludes it from this health check; it does not fix the vulnerability. Prefer upgrading to a patched version when one is available.

### Adding advisory fields to the result meta

To keep stored results small, only these fields of each advisory are added to the result meta: `title`, `link`, `cve`, `severity`, `affectedVersions` and `reportedAt`.

You can include more fields with `additionalAdvisoryFieldInMeta()` or `additionalAdvisoryFieldsInMeta()`:

```php
SecurityAdvisoriesCheck::new()
    ->additionalAdvisoryFieldInMeta('advisoryId')   // Include a single field
    ->additionalAdvisoryFieldsInMeta([              // Include multiple fields
        'remoteId',
        'sources',
    ]);
```

Packagist also provides `advisoryId`, `packageName`, `remoteId`, `source`, `sources` and `composerRepository`.

## Documentation

The documentation of this package is available [inside the docs of Laravel Health](https://spatie.be/docs/laravel-health/v1/available-checks/security-advisories).

## Support us

[<img src="https://spatie.be/github-ad-image/security-advisories-health-check.jpg" width="419px" />](https://spatie.be/github-ad-click/security-advisories-health-check)

We invest a lot of resources into creating [best in class open source packages](https://spatie.be/open-source). You can support us by [buying one of our paid products](https://spatie.be/open-source/support-us).

We highly appreciate you sending us a postcard from your hometown, mentioning which of our package(s) you are using. You'll find our address on [our contact page](https://spatie.be/about-us). We publish all received postcards on [our virtual postcard wall](https://spatie.be/open-source/postcards).

## Testing

```bash
composer test
```

## Changelog

Please see [CHANGELOG](CHANGELOG.md) for more information on what has changed recently.

## Contributing

Please see [CONTRIBUTING](https://github.com/spatie/.github/blob/main/CONTRIBUTING.md) for details.

## Security Vulnerabilities

Please review [our security policy](../../security/policy) on how to report security vulnerabilities.

## Credits

- [Freek Van der Herten](https://github.com/freekmurze)
- [All Contributors](../../contributors)

## License

The MIT License (MIT). Please see [License File](LICENSE.md) for more information.
