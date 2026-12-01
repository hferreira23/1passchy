# Changelog

## [1.0.0](https://github.com/hferreira23/1passchy/compare/0.3.1...1.0.0) (2026-12-01)


### ⚠ BREAKING CHANGES

* **plugin:** the plugin ID, IPC target, settings identity, installation path, and runtime directory change to io.github.hferreira23.1passchy. Reinstall under the new ID and reapply settings, bar entries, and bindings. Old settings and caches are not imported. Bridge update commands are removed. Index URLs become hostnames, probe output is minimized and vault-qualified, and explicit copy fields use exact IDs instead of labels. Private RAM-backed storage, Python/Linux pidfds, and sensitive clipboard support are required. URL opening requires confirmation and only accepts credential-free HTTP(S).

### Features

* **plugin:** copy secure notes and SSH keys ([#5](https://github.com/hferreira23/1passchy/issues/5)) ([9cd650c](https://github.com/hferreira23/1passchy/commit/9cd650c5ec6542c9f663ad7c3540fa9b10eaf533))
* **plugin:** namespace fork, harden vault access, and reduce CLI calls ([#1](https://github.com/hferreira23/1passchy/issues/1)) ([39c3a81](https://github.com/hferreira23/1passchy/commit/39c3a816dfd23fb56c72f8694076d8322876d202))

## [0.3.1](https://github.com/hferreira23/1passchy/compare/0.3.0...0.3.1) (2026-12-01)


### Continuous Integration

* add release automation and dependency updates ([#2](https://github.com/hferreira23/1passchy/issues/2)) ([3092343](https://github.com/hferreira23/1passchy/commit/3092343bb4d4017f869187f3def1ebb58e644e68))
