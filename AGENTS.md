# Repository Guidelines

## Project Structure & Module Organization
- `java-client/` contains the main Elasticsearch Java client library.
- `rest5-client/` provides the REST 5 transport.
- `examples/` and `example-transports/` hold sample usage and transport integrations.
- `docs/` and `README.md` cover public documentation; `tools/` and `buildSrc/` support build tooling.
- `config/` stores build and CI configuration.

## Build, Test, and Development Commands
- `./gradlew check` runs checkstyle and the test suite; run this before opening a PR.
- `./gradlew :java-client:test` runs unit tests for the main client module.
- `./gradlew :rest5-client:test` runs tests for the REST 5 transport module.
- `./gradlew resolveDependencies` prefetches dependencies to speed up builds.

## Coding Style & Naming Conventions
- Checkstyle is enforced in the Gradle build; follow existing formatting in nearby files.
- Generated API types live under `co.elastic.clients.elasticsearch` and are not edited directly.
- For changes to generated code, open an issue describing the desired API so the generator can be updated.

## Testing Guidelines
- Tests are JUnit-based and live under each module’s `src/test/java`.
- Prefer focused unit tests in the module you modify; keep tests deterministic.

## Commit & Pull Request Guidelines
- Sign the Elastic CLA before submitting changes.
- Keep commits focused and explain the “why” in the PR description.
- Ensure `./gradlew check` passes and mention tests run in the PR.

## Environment & Tooling
- Java 17+ is required; use the Gradle wrapper `./gradlew`.
- Docker is used for some tests that start Elasticsearch.
