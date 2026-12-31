# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [14.4.0] - 2026-12-31

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 44.6.1 → 44.7.0 (minor)

## [14.3.2] - 2026-12-31

### Changed
- Maven wrapper: use the script-only wrapper of maven-wrapper 3.4.0 without the `maven-wrapper.jar`

## [14.3.1] - 2026-12-30

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 44.6.0 → 44.6.1 (patch)

## [14.3.0] - 2026-12-30

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 44.5.0 → 44.6.0 (minor)

## [14.2.0] - 2026-12-30

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 44.2.0 → 44.5.0 (minor)

## [14.1.0] - 2026-12-23

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 44.1.0 → 44.2.0 (minor)

## [14.0.0] - 2026-12-22

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 43.4.0 → 44.1.0 (major)
- **com.microsoft.playwright:playwright**: 1.66.0 → 1.66.1 (patch)

## [13.4.0] - 2026-12-20

### Dependencies
- **com.microsoft.playwright:playwright**: 1.65.2 → 1.66.0 (minor)

## [13.3.0] - 2026-12-18

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 43.3.0 → 43.4.0 (minor)

## [13.2.0] - 2026-12-18

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 43.1.0 → 43.3.0 (minor)

## [13.1.0] - 2026-12-16

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 43.0.0 → 43.1.0 (minor)

## [13.0.0] - 2026-12-16

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 42.7.0 → 43.0.0 (major)

## [12.4.0] - 2026-12-13

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 42.6.0 → 42.7.0 (minor)

## [12.3.0] - 2026-12-09

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 42.5.0 → 42.6.0 (minor)

## [12.2.0] - 2026-12-09

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 42.2.0 → 42.5.0 (minor)

## [12.1.0] - 2026-12-06

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 42.0.0 → 42.2.0 (minor)
- **com.microsoft.playwright:playwright**: 1.65.1 → 1.65.2 (patch)

## [12.0.0] - 2026-12-03

### Changed

- Tests adapted to REST Assured 7, which no longer brings Apache HttpClient 4: Spring's `HttpHeaders` and the JDK's
  `Base64` instead of Apache HttpClient and Commons Codec, `json-path-gpath` and `xml-path-gpath` instead of the
  relocated `json-path` and `xml-path`

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.46.0 → 42.0.0 (major)

## [11.24.0] - 2026-12-02

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.45.1 → 41.46.0 (minor)

## [11.23.0] - 2026-12-02

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.44.0 → 41.45.1 (minor)

## [11.22.0] - 2026-11-26

### Changed

- Configure the redirect URI and scope validation on the authorization endpoint, as required by Spring Authorization Server 7.2

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.42.0 → 41.44.0 (minor)

## [11.21.0] - 2026-11-25

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.41.0 → 41.42.0 (minor)

## [11.20.0] - 2026-11-22

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.39.0 → 41.41.0 (minor)
- **com.microsoft.playwright:playwright**: 1.65.0 → 1.65.1 (patch)

## [11.19.0] - 2026-11-18

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.37.0 → 41.39.0 (minor)

## [11.18.0] - 2026-11-15

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.36.0 → 41.37.0 (minor)
- **com.microsoft.playwright:playwright**: 1.64.0 → 1.65.0 (minor)

## [11.17.0] - 2026-11-11

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.34.0 → 41.36.0 (minor)

## [11.16.0] - 2026-11-09

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.29.1 → 41.34.0 (minor)

## [11.15.2] - 2026-11-03

### Fixed
- `CustomLoginDetails` threw an NPE (`500`) when a login form submitted the `bproles` checkboxes but omitted `additionalbproles` entirely.

## [11.15.1] - 2026-11-01

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.29.0 → 41.29.1 (patch)

## [11.15.0] - 2026-10-28

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.27.0 → 41.29.0 (minor)

## [11.14.0] - 2026-10-27

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.25.0 → 41.27.0 (minor)

## [11.13.0] - 2026-10-27

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.23.0 → 41.25.0 (minor)

## [11.12.0] - 2026-10-21

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.21.0 → 41.23.0 (minor)
- **com.microsoft.playwright:playwright**: 1.63.0 → 1.64.0 (minor)

## [11.11.0] - 2026-10-18

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.20.0 → 41.21.0 (minor)

## [11.10.0] - 2026-10-14

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.19.0 → 41.20.0 (minor)

## [11.9.0] - 2026-10-12

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.18.1 → 41.19.0 (minor)

## [11.8.0] - 2026-10-11

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.14.0 → 41.18.1 (minor)

## [11.7.0] - 2026-10-01

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.13.0 → 41.14.0 (minor)

## [11.6.0] - 2026-10-01

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.10.0 → 41.13.0 (minor)

## [11.5.0] - 2026-09-27

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.9.0 → 41.10.0 (minor)

## [11.4.0] - 2026-09-23

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.7.0 → 41.9.0 (minor)

## [11.3.0] - 2026-09-17

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.5.1 → 41.7.0 (minor)

## [11.2.1] - 2026-09-17

### Removed
- Removed the explicit versions on `io.rest-assured:json-path` and `io.rest-assured:xml-path`: both used the parent's own `${rest-assured.version}` for artifacts `jeap-internal-spring-boot-parent` already manages.

## [11.2.0] - 2026-09-16

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.3.0 → 41.5.1 (minor)

## [11.1.0] - 2026-09-15

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 41.1.0 → 41.3.0 (minor)
- **com.microsoft.playwright:playwright**: 1.62.0 → 1.63.0 (minor)

## [11.0.0] - 2026-09-13

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 40.11.0 → 41.1.0 (major)

## [10.10.0] - 2026-09-09

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 40.9.2 → 40.11.0 (minor)

## [10.9.0] - 2026-09-06

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 40.8.0 → 40.9.2 (minor)

## [10.8.0] - 2026-09-03

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 40.7.0 → 40.8.0 (minor)

## [10.7.0] - 2026-09-02

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 40.5.0 → 40.7.0 (minor)

## [10.6.0] - 2026-09-02

### Added

- Add `mockserver.introspection-endpoint-audience-check` with modes `off`, `warn`, and `on` (default: `off`), and log the configured mode at startup

### Changed

- Add audience validation in `CustomTokenIntrospectionAuthenticationProvider`: set `active=false` only in `on` mode when the client ID is missing from the token audience; keep `active=true` in `warn` and `off` modes

## [10.5.0] - 2026-08-31

### Added

- Add configurable OpenID Connect post-logout redirect URIs

## [10.4.0] - 2026-08-28

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 40.4.0 → 40.5.0 (minor)

## [10.3.0] - 2026-08-28

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 40.2.0 → 40.4.0 (minor)

## [10.2.0] - 2026-08-26

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 40.1.0 → 40.2.0 (minor)

## [10.1.0] - 2026-08-24

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 40.0.0 → 40.1.0 (minor)

## [10.0.0] - 2026-08-21

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 39.5.0 → 40.0.0 (major)

## [9.1.0] - 2026-08-19

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 39.0.1 → 39.5.0 (minor)

## [9.0.0] - 2026-08-16

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 38.6.0 → 39.0.1 (major)

## [8.6.0] - 2026-08-13

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 38.5.0 → 38.6.0 (minor)

## [8.5.0] - 2026-08-12

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 38.3.0 → 38.5.0 (minor)

## [8.4.0] - 2026-08-11

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 38.2.0 → 38.3.0 (minor)

## [8.3.0] - 2026-08-10

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 38.1.0 → 38.2.0 (minor)

## [8.2.0] - 2026-08-05

### Dependencies
- Updated dependencies

## [8.1.0] - 2026-08-04

### Dependencies
- **com.microsoft.playwright:playwright**: 1.61.0 → 1.62.0 (minor)

## [8.0.1] - 2026-08-02

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 38.0.0 → 38.0.1 (patch)

## [8.0.0] - 2026-07-29

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 37.6.0 → 38.0.0 (major)

## [7.3.0] - 2026-07-26

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 37.4.0 → 37.6.0 (minor)

## [7.2.0] - 2026-07-23

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 37.2.0 → 37.4.0 (minor)

## [7.1.0] - 2026-07-22

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 37.0.0 → 37.2.0 (minor)

## [7.0.0] - 2026-07-21

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 36.10.0 → 37.0.0 (major)

## [6.7.0] - 2026-07-18

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 36.9.0 → 36.10.0 (minor)

## [6.6.1] - 2026-07-15

### Fixed

- Skip Playwright browser download when launching the system-installed Chrome in the login page CSP test

## [6.6.0] - 2026-07-15

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 36.8.0 → 36.9.0 (minor)

## [6.5.0] - 2026-07-15

### Fixed

- Use a two-letter ISO 3166-1 country code in the JWK signing certificate's subject/issuer DN, as enforced by Bouncycastle 1.85 (JEAP-7270)

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 36.7.0 → 36.8.0 (minor)

## [6.4.0] - 2026-07-13

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 36.3.1 → 36.7.0 (minor)

## [6.3.0] - 2026-07-08

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 36.2.0 → 36.3.1 (minor)

## [6.2.0] - 2026-07-06

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 36.1.0 → 36.2.0 (minor)

## [6.1.0] - 2026-06-30

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 36.0.0 → 36.1.0 (minor)

## [6.0.0] - 2026-06-30

### Dependencies
- **ch.admin.bit.jeap:jeap-spring-boot-parent**: 35.11.0 → 36.0.0 (major)
- **commons-logging:commons-logging**: 1.3.6 → 1.4.0 (minor)
- **com.microsoft.playwright:playwright**: 1.60.0 → 1.61.0 (minor)

## [5.5.0] - 2026-06-29

### Fixed

- Disable inline event handlers on the login/logout forms to comply with the CSP from `jeap-spring-boot-web-config-starter`
- Disable browser caching of the login/logout forms by overriding the starter's `Cache-Control` headers

## [5.4.0] - 2026-06-23

### Changed

- Update parent from 35.6.0 to 35.11.0

## [5.3.1] - 2026-06-16

### Fixed

- Sonar issues
- Deprecated spring boot starter

## [5.3.0] - 2026-06-12

### Changed

- Update parent from 35.3.0 to 35.6.0

## [5.2.0] - 2026-06-10

### Added

- Add dependency `jeap-spring-boot-web-config-starter`

## [5.1.0] - 2026-06-04

### Changed

- Update parent from 35.0.0 to 35.3.0

## [5.0.0] - 2026-05-28

### Changed

- Official release with spring boot 4

## [3.47.0] - 2026-04-16

### Changed

- Update parent from 33.2.0 to 33.3.0

## [3.46.0] - 2026-04-13

### Changed

- Update parent from 33.1.1 to 33.2.0

## [3.45.0] - 2026-04-09

### Changed

- Update parent from 33.1.0 to 33.1.1

## [3.44.0] - 2026-04-09

### Changed

- Update parent from 33.0.0 to 33.1.0

## [3.43.0] - 2026-04-02

### Changed

- Update parent from 32.0.0 to 33.0.0

## [3.42.0] - 2026-03-31

### Changed

- Update parent from 31.5.0 to 32.0.0

## [3.41.0] - 2026-03-26

### Changed

- Update parent from 31.4.0 to 31.5.0

## [3.40.0] - 2026-03-23

### Changed

- Update parent from 31.0.0 to 31.4.0

## [3.39.0] - 2026-03-12

### Changed

- Update parent from 30.20.0 to 31.0.0

## [3.38.0] - 2026-03-10

### Changed

- Update parent from 30.19.0 to 30.20.0

## [3.37.0] - 2026-03-05

### Changed

- Update parent from 30.18.0 to 30.19.0

## [3.36.0] - 2026-03-02

### Changed

- Update parent from 30.15.0 to 30.18.0

## [3.35.0] - 2026-01-28

### Changed

- Update parent from 30.14.0 to 30.15.0

## [3.34.0] - 2026-01-26

### Changed

- Update parent from 30.8.0 to 30.14.0

## [3.33.0] - 2026-01-14

### Changed

- Update parent from 30.7.0 to 30.8.0

## [3.32.0] - 2026-01-07

### Changed

- Update parent from 30.6.0 to 30.7.0

## [3.31.0] - 2025-12-23

### Changed

- Update parent from 30.5.0 to 30.6.0

## [3.30.0] - 2025-12-19

### Changed

- Update parent from 30.4.0 to 30.5.0

## [3.29.0] - 2025-12-17

### Changed

- Update parent from 30.3.0 to 30.4.0

## [3.28.0] - 2025-12-16

### Changed

- Update parent from 30.2.0 to 30.3.0

## [3.27.0] - 2025-12-08

### Changed

- Update parent from 30.1.0 to 30.2.0

## [3.26.0] - 2025-12-05

### Changed

- Update parent from 30.0.0 to 30.1.0

## [3.25.0] - 2025-12-03

### Changed

- Update parent from 29.4.0 to 30.0.0

## [3.24.0] - 2025-12-02

### Changed

- Update parent from 29.2.0 to 29.4.0

## [3.23.0] - 2025-11-28

### Changed

- Update parent from 28.3.0 to 29.2.0

## [3.22.0] - 2025-11-14

### Changed

- Update parent from 27.4.0 to 28.3.0

## [3.21.0] - 2025-10-03

### Changed

- Update parent from 27.3.0 to 27.4.0

## [3.20.0] - 2025-09-29

### Changed

- Update parent from 27.2.0 to 27.3.0

## [3.19.0] - 2025-09-19

### Changed

- Update parent from 27.1.1 to 27.2.0

## [3.18.0] - 2025-09-11

### Changed

- Update parent from 26.76.0 to 27.1.1

## [3.17.0] - 2025-09-02

### Changed

- Update parent from 26.75.1 to 26.76.0

## [3.16.0] - 2025-08-29

### Changed

- Update parent from 26.74.0 to 26.75.1

## [3.15.0] - 2025-08-26

### Changed

- Update parent from 26.72.0 to 26.74.0

## [3.14.0] - 2025-08-19

### Changed

- Added requested scopes from the context to the ID token, enabling filtering of BPRoles when a BP-scoped profile is configured for the client.

## [3.13.0] - 2025-08-05

### Changed

- Update parent from 26.71.0 to 26.72.0

## [3.12.0] - 2025-07-25

### Changed

- Update parent from 26.68.0 to 26.71.0

## [3.11.0] - 2025-07-08

### Changed

- Update parent from 26.67.0 to 26.68.0

## [3.10.0] - 2025-07-04

### Changed

- Update parent from 26.61.0 to 26.67.0

## [3.9.3] - 2025-06-18

### Changed

- Nothing (Revert Test Config)

## [3.9.2] - 2025-06-18

### Changed

- Nothing (SonarQube Test)

## [3.9.1] - 2025-06-17

### Changed

- Nothing (SonarQube Test)

## [3.9.0] - 2025-06-17

### Changed

- Update parent from 26.57.0 to 26.61.0

## [3.8.0] - 2025-06-13

### Changed

- Update parent from 26.55.0 to 26.57.0

## [3.7.0] - 2025-06-06

### Changed

- Update parent from 26.48.1 to 26.55.0

## [3.6.0] - 2025-05-14

### Added

- Added JeapRolesPruningTokenMapper to prune userroles and bproles claims in access token

## [3.5.0] - 2025-04-15

### Changed

- Update parent from 26.42.0 to 26.43.2

## [3.4.0] - 2025-04-01

### Changed

- Update parent from 26.33.0 to 26.42.0

## [3.3.0] - 2025-03-06

### Changed

- Update parent from 26.24.2 to 26.33.0

## [3.2.0] - 2025-02-13

### Changed

- Update parent from 26.23.0 to 26.24.2
- Disable license plugins for service instances

## [3.1.0] - 2025-02-10

### Changed

- Update parent from 26.22.3 to 26.23.0
- Publish to maven central

## [3.0.0] - 2025-01-31

### Changed

- Prepare repository for Open Source distribution
- Remove static keystore and generate a key at startup to avoid storing sensitive information in the repository
  - The properties `mockserver.jwt*` have been removed
  - If you require the generated key pair in custom code based on the mockserver, you can simply inject the KeyPair as a
    Spring bean

## [2.33.0] - 2024-01-15

### Changed
- Switched to a multi-module project and added the module jeap-oauth-mock-server-instance which will instantiate a mock server instance when used as parent project.
- Updated parent to 26.22.3

## [2.32.0] - 2024-12-19

### Changed

- Update parent to 26.21.1

## [2.31.2] - 2024-12-17

### Changed

- Add "alg" key in JWKS endpoint
- Update parent to 26.20.0

## [2.31.1] - 2024-11-01

### Changed

- Provide the favicon in html template

## [2.31.0] - 2024-10-31

### Changed

- Update parent from 26.4.0 to 26.5.0

## [2.30.0] - 2024-10-25

### Changed

- Updated matching logic to support exact and wildcard matching for redirect URIs
 
## [2.29.0] - 2024-10-17

### Changed

- Update parent from 26.3.0 to 26.4.0

## [2.28.0] - 2024-09-20

### Changed

- Update parent from 26.0.0 to 26.3.0

## [2.27.0] - 2024-09-06

### Changed

- Update parent from 25.4.0 to 26.0.0

## [2.26.0] - 2024-08-22

### Changed

- Update parent from 24.5.0 to 25.4.0

## [2.25.0] - 2024-07-17

### Changed

- Add x.509 claims (x5c, x5t, x5t#S256) to jwks endpoint

## [2.24.0] - 2024-07-16

### Changed

- Update parent from 23.15.0 to 24.5.0

## [2.23.0] - 2024-04-18

### Changed

- Updated parent from 23.12.0 to 23.15.0
- Added support for dynamic scopes

## [2.22.0] - 2024-03-28

### Changed

- Update parent from 23.10.4 to 23.12.0

## [2.21.0] - 2024-03-14

### Changed

- Update parent from 23.6.1 to 23.10.4

## [2.20.0] - 2024-02-27

### Changed
 
- Updated parent from 23.0.0 to 23.6.1
- Removed webflux test dependency

## [2.19.0] - 2024-02-05

### Changed

- Update parent from 22.5.0 to 23.0.0

## [2.18.0] - 2024-01-25

### Changed

- Update parent from 22.4.0 to 22.5.0

## [2.17.0] - 2024-01-25

### Changed

- Update parent from 22.2.3 to 22.4.0

## [2.16.0] - 2024-01-23

### Changed

- Update parent from 22.2.2 to 22.2.3

## [2.15.0] - 2024-01-23

### Changed

- Update parent from 22.1.0 to 22.2.2

## [2.14.0] - 2024-01-16

### Changed

- Update parent from 22.0.0 to 22.1.0

## [2.13.0] - 2024-01-09

### Changed

- Update parent from 21.2.0 to 22.0.0

## [2.12.0] - 2024-01-03

### Changed

- EiamJwtAccessTokenCustomizer is now public so it can be used by other projects

## [2.11.0] - 2023-12-21

### Added

- JEAP-4134: Support for additional User Claims. They can be configured within the configuration properties under "additional-claims". E.g. "acr" in EIAM Token. 

## [2.10.0] - 2023-12-14

### Changed

- Update parent from 21.0.0 to 21.2.0 (spring boot 3.2)

## [2.9.0] - 2023-11-22

### Changed

- Update parent from 20.10.1 to 21.0.0

## [2.8.0] - 2023-11-09

### Changed

- Upgraded jeap-spring-boot-parent to version 20.10.1 and spring-security-oauth2-authorization-server to version 1.1.3.

## [2.7.1] - 2023-08-24

### Added

- Add id to submit button in login form

## [2.7.0] - 2023-08-16

### Changed

- Upgraded to spring boot 3.1 and spring-security-oauth2-authorization-server version 1.1.1

## [2.6.0] - 2023-08-09

### Changed

- Update parent from 19.16.1 to 19.17.0

## [2.5.0] - 2023-08-08

### Changed

- Update parent from 19.10.1 to 19.16.1

## [2.4.1 - 2023/05/23]

### Fixed

- JEAP-3642: redirect after logout will now end up on an logout page instead of "Whitelabel Error Page" 

## [2.4.0 - 2023/04/24]

### Changed

- Set token validity to 1 hour (instead 5 minutes)
- Upgraded jeap-spring-boot-parent from 19.9.0 to 19.10.1

## [2.3.0 - 2023/04/17]

### Changed

- Added admin_dir_uid claim to user information and login form.
- Upgraded jeap-spring-boot-parent from 19.8.0 to 19.9.0 to have support for admin_dir_uid claim.

## [2.2.5 - 2023/03/30]

### Changed

- Log helpful error message if the redirect URI does not match for a client

## [2.2.4 - 2023/03/29]

### Changed

- Add keycloak-/jeap-starter-compatible JWK cert endpoint without redirect

## [2.2.3 - 2023/03/28]

### Changed

- Add keycloak-/jeap-starter-compatible JWK cert endpoint redirect

## [2.2.2 - 2023/03/21]

### Changed

- Add email field to user data / login form

## [2.2.1 - 2023/02/21]

### Changed

- Return userroles/bproles claims in userinfo endpoint

## [2.2.0 - 2023/01/26]

### Changed

- Added B2B to AuthContext
- If no context is defined for a configured client, accept all AuthorizationGrantTypes and AuthenticationMethods.
  Otherwise, use the predefined AuthorizationGrantTypes and AuthenticationMethods defined in the enum AuthContext.

## [2.1.1 - 2023/01/19]

### Changed

- Added CLIENT_SECRET_POST to AuthContext USER for Swagger

## [2.1.0 - 2022/11/29]

### Changed

- Added option to provide a custom token format bean

## [2.0.0 - 2022/11/28]

### Changed

- Upgrade dependencies, change server framework to Spring Authorization Server

## [1.6.1 - 2022/10/11]

### Changed

- Set user SecurityFilterChain bean to the same order as the deprecated WebSecurityConfigurerAdapter was before.

## [1.6.0 - 2022/10/06]

### Changed

- Upgraded to jeap parent 18.0.0.

## [1.5.3 - 2022/06/20]

### Changed

- Add header to allow for silent refresh to work

## [1.5.2 - 2021/07/05]

### Changed

- Load bootstrap.css locally

## [1.5.1 - 2021/06/04]

### Changed

- Updated to spring-boot-parent 14.0.3

## [1.5.0 - 2021/06/01]

### Changed

- Updated to spring-boot-parent 14.0.0

## [1.4.5 - 2020/11/25]

### Changed

- Fixed duplicated source plugin

## [1.4.4 - 2020/11/25]

### Changed

- Updated to latest parent, including Javadoc and Source generation

## [1.4.3 - 2020/11/05]

### Changed

- Sort BP IDs by number / alphabetically

## [1.4.2 - 2020/11/05]

### Changed

- Fix broken mock server login when using angular-oidc-client after adding Id token due to missing sub in user info
- Fix BP roles configured in client section not offered in login form

## [1.4.1 - 2020/11/04]

### Changed

- see JEAP-1717 npe bugfix, if no user role is set for a user

## [1.4.0 - 2020/10/28]

### Changed

- see JEAP-1717 selectable users

## [1.3.1 - 2020/09/21]

### Changed

- First release using new build pipeline - no changes

## [1.3.0 - 2020/09/21]

### Added

- Returning an ID-Token

## [1.2.0 - 2020/08/06]

### Added

- Serving JWK certificates under /protocol/openid-connect/certs, tuhus eliminating the need for configuring a JWKS
  endpoint whn using the mock server

### Changed

- Updated to latest parent project and spring boot 2.3

## [1.1.3 - 2020/06/16]

### Added

- Updated to latest jEAP parent

## [1.1.2 - 2020/06/02]

### Added

- Include monitoring starter to expose actuator endpoints

## [1.1.1 - 2020/06/02]

### Fixed

- If specified by the user, set the PAMS id from the login page also as subject of the token and not just as
  preferred_username.

## [1.1.0 - 2020/04/24]

### Added

Extended Token with:

- extId
- loginLevel

## [1.0.0 - 2020/02/10]

### Changed

- Remove Static Reference in login.html

## [1.0.0 - 2020/02/10]

### Added

- Initial Version
