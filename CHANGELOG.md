# Changelog

## [1.0.2](https://github.com/hferreira23/1passchy/compare/1.0.1...1.0.2) (2026-12-02)


### Performance Improvements

* **otp:** publish validated code batches once ([#14](https://github.com/hferreira23/1passchy/issues/14)) ([465fc18](https://github.com/hferreira23/1passchy/commit/465fc18dd414560f33da271c1179b9ad3ba58bf2))


### Tests

* **panel:** cover warm reopen authorization boundaries ([#12](https://github.com/hferreira23/1passchy/issues/12)) ([6e52a63](https://github.com/hferreira23/1passchy/commit/6e52a635bfa5dab33647bdd4bbbb28e7b0ce1b84))
* **perf:** add synthetic panel startup baselines ([#10](https://github.com/hferreira23/1passchy/issues/10)) ([b948221](https://github.com/hferreira23/1passchy/commit/b9482219904c760aa1ab00f4079bda25ac371a10))

## [1.0.1](https://github.com/hferreira23/1passchy/compare/1.0.0...1.0.1) (2026-12-01)


### Bug Fixes

* **panel:** improve secret list scrolling and hover selection ([#7](https://github.com/hferreira23/1passchy/issues/7)) ([d60f5e9](https://github.com/hferreira23/1passchy/commit/d60f5e9e8667cfaac3c41e13b6aafe4e121b4553))


### Documentation

* **roadmap:** plan incremental Python bridge migration ([#9](https://github.com/hferreira23/1passchy/issues/9)) ([3824551](https://github.com/hferreira23/1passchy/commit/3824551e11c66a8c4e63987deb6d65f4fd7942bf))
* **roadmap:** plan performance and Python 3.14 improvements ([#6](https://github.com/hferreira23/1passchy/issues/6)) ([3597d4c](https://github.com/hferreira23/1passchy/commit/3597d4c2f31e5fadabd8c8492d65207949074f49))

## [1.0.0](https://github.com/hferreira23/1passchy/compare/0.3.1...1.0.0) (2026-12-01)


### ⚠ BREAKING CHANGES

* **plugin:** the plugin ID, IPC target, settings identity, installation path, and runtime directory change to io.github.hferreira23.1passchy. Reinstall under the new ID and reapply settings, bar entries, and bindings. Old settings and caches are not imported. Bridge update commands are removed. Index URLs become hostnames, probe output is minimized and vault-qualified, and explicit copy fields use exact IDs instead of labels. Private RAM-backed storage, Python/Linux pidfds, and sensitive clipboard support are required. URL opening requires confirmation and only accepts credential-free HTTP(S).

### Features

* **plugin:** copy secure notes and SSH keys ([#5](https://github.com/hferreira23/1passchy/issues/5)) ([9cd650c](https://github.com/hferreira23/1passchy/commit/9cd650c5ec6542c9f663ad7c3540fa9b10eaf533))
* **plugin:** namespace fork, harden vault access, and reduce CLI calls ([#1](https://github.com/hferreira23/1passchy/issues/1)) ([39c3a81](https://github.com/hferreira23/1passchy/commit/39c3a816dfd23fb56c72f8694076d8322876d202))

## [0.3.1](https://github.com/hferreira23/1passchy/compare/0.3.0...0.3.1) (2026-12-01)


### Continuous Integration

* add release automation and dependency updates ([#2](https://github.com/hferreira23/1passchy/issues/2)) ([3092343](https://github.com/hferreira23/1passchy/commit/3092343bb4d4017f869187f3def1ebb58e644e68))
