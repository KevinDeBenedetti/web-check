# Changelog

## [0.1.2](https://github.com/KevinDeBenedetti/web-check/compare/v0.1.1...v0.1.2) (2026-12-22)


### 🚀 Features

* add checks for public IP addresses and update web-check version to 0.1.1 ([51ff3a0](https://github.com/KevinDeBenedetti/web-check/commit/51ff3a002e37b4eb2c41e316c66a5d4eb0473b3b))
* add custom SSRF validation and integrate httpx-secure for DNS checks ([7f647c9](https://github.com/KevinDeBenedetti/web-check/commit/7f647c97879ac8ac1aa4f7bf10329515e6827ad8))
* Add new architecture for web-check ([4ada477](https://github.com/KevinDeBenedetti/web-check/commit/4ada477c72858c9abbd5060573e38ce72e22d454))
* add UI components (Badge, Button, Card, Checkbox, Input, Label, Tooltip) and utility functions ([d56a293](https://github.com/KevinDeBenedetti/web-check/commit/d56a293c76f2b73d8e6fcf6278d9f892e7a73957))
* **api:** enforce API key in headers only, remove query parameter support ([a8ad115](https://github.com/KevinDeBenedetti/web-check/commit/a8ad115e24a58a1c240c269ced60c34bdd03ae9a))
* **api:** report ffuf, sqlmap and scanner failures instead of empty scans ([599237e](https://github.com/KevinDeBenedetti/web-check/commit/599237e1350db03f51e2e479649677c0f6eecebd))
* **api:** scope checks, scan profiles, scoring, comparison and exports ([0857a56](https://github.com/KevinDeBenedetti/web-check/commit/0857a56154dc36cf95571d86b5a66617d6b36433))
* clearer my-check errors, DNS resolution in /api/quick/dns and scanner tests ([0910baf](https://github.com/KevinDeBenedetti/web-check/commit/0910bafbdeee8b2a1eab3dec777a8af197400b51)), closes [#102](https://github.com/KevinDeBenedetti/web-check/issues/102) [#103](https://github.com/KevinDeBenedetti/web-check/issues/103) [#104](https://github.com/KevinDeBenedetti/web-check/issues/104) [#105](https://github.com/KevinDeBenedetti/web-check/issues/105)
* code structure for improved readability and maintainability; remove redundant code blocks and optimize existing functions. ([e49f591](https://github.com/KevinDeBenedetti/web-check/commit/e49f591bda8d49eca25b6a93cf8fd651f72cb7e2))
* define tool configurations and API services ([d56a293](https://github.com/KevinDeBenedetti/web-check/commit/d56a293c76f2b73d8e6fcf6278d9f892e7a73957))
* Enhance security scan workflows and improve error handling in CLI commands ([92de90e](https://github.com/KevinDeBenedetti/web-check/commit/92de90e80c3975d0f2dd5c3844fb6444880e182f))
* harden my-check and web-check, and require every CI job ([1bc9789](https://github.com/KevinDeBenedetti/web-check/commit/1bc9789e267e3a1f6f3e043fd861a14f1347f542)), closes [#58](https://github.com/KevinDeBenedetti/web-check/issues/58) [#59](https://github.com/KevinDeBenedetti/web-check/issues/59) [#60](https://github.com/KevinDeBenedetti/web-check/issues/60) [#61](https://github.com/KevinDeBenedetti/web-check/issues/61) [#62](https://github.com/KevinDeBenedetti/web-check/issues/62) [#63](https://github.com/KevinDeBenedetti/web-check/issues/63) [#64](https://github.com/KevinDeBenedetti/web-check/issues/64) [#65](https://github.com/KevinDeBenedetti/web-check/issues/65) [#66](https://github.com/KevinDeBenedetti/web-check/issues/66) [#73](https://github.com/KevinDeBenedetti/web-check/issues/73) [#74](https://github.com/KevinDeBenedetti/web-check/issues/74) [#75](https://github.com/KevinDeBenedetti/web-check/issues/75)
* implement DNS check domain validation and add SSRF protection tests ([9abafec](https://github.com/KevinDeBenedetti/web-check/commit/9abafec48a0d20c86c0fcd3ad6c7fb03ebfd77d2))
* initialize release-please for first release ([c8fb5ca](https://github.com/KevinDeBenedetti/web-check/commit/c8fb5cac8cd794ffdb62e284ac894328d07fc0e0))
* merge Docker hardening, API auth and scan lifecycle fixes into the web UI branch ([47ca812](https://github.com/KevinDeBenedetti/web-check/commit/47ca812a78db44c66f3350681b2cd953e279edd0))
* **my-check:** configure the kube-bench Job wait and parallelism, skip virtual-kubelet nodes ([af86224](https://github.com/KevinDeBenedetti/web-check/commit/af86224a4c90d1cfb354d0b49e1db4d579a409ff)), closes [#98](https://github.com/KevinDeBenedetti/web-check/issues/98) [#99](https://github.com/KevinDeBenedetti/web-check/issues/99) [#100](https://github.com/KevinDeBenedetti/web-check/issues/100)
* Remove unnecessary permissions from CI/CD workflows ([eca49d3](https://github.com/KevinDeBenedetti/web-check/commit/eca49d38e68c5ec61a045400618c18e5183f5a78))
* run kube-bench in the cluster, read scan modules from the catalog, harden XSStrike and sqlmap results ([9c16608](https://github.com/KevinDeBenedetti/web-check/commit/9c16608e5273a2f7f6b9cc2b9de2f0a273e23ac6)), closes [#76](https://github.com/KevinDeBenedetti/web-check/issues/76) [#77](https://github.com/KevinDeBenedetti/web-check/issues/77) [#78](https://github.com/KevinDeBenedetti/web-check/issues/78) [#79](https://github.com/KevinDeBenedetti/web-check/issues/79)
* run kube-bench on every node, default scan full to the catalog profile, end timed-out checks ([8c60b0c](https://github.com/KevinDeBenedetti/web-check/commit/8c60b0ce3caa5f727b1c37f03275feab7a16d94d)), closes [#86](https://github.com/KevinDeBenedetti/web-check/issues/86) [#87](https://github.com/KevinDeBenedetti/web-check/issues/87) [#88](https://github.com/KevinDeBenedetti/web-check/issues/88)
* Update CI/CD workflows and enhance TLS certificate validation with minimum TLS version ([18de6f7](https://github.com/KevinDeBenedetti/web-check/commit/18de6f73f368547cd6dd972842444697f1ccfdb9))
* **web:** local web UI to run, follow and review scans ([b82b846](https://github.com/KevinDeBenedetti/web-check/commit/b82b846bfd07cec12721a7715de52e537a608b9e))


### 🐛 Bug Fixes

* **api:** harden trust boundaries and stop reporting failed scanners as empty scans ([39924ad](https://github.com/KevinDeBenedetti/web-check/commit/39924ad130651e04189942cec4d9d48a53c38034))
* **api:** issues found while testing the UI end to end ([512d3c0](https://github.com/KevinDeBenedetti/web-check/commit/512d3c06b5d26680627d0f188e9777920ad5e4bc))
* **api:** report invalid certificate chains instead of failing the TLS check ([3146240](https://github.com/KevinDeBenedetti/web-check/commit/31462403f82ca8c49a8b0282d9f7fa69910692f6))
* **api:** scan lifecycle, output collisions, nuclei CVE and ZAP timeout bugs ([f5bc5d2](https://github.com/KevinDeBenedetti/web-check/commit/f5bc5d2f4b73bc4528c2ebee3dc3a02bfe01f2f7))
* audit only Ready Linux nodes with kube-bench and expand ~ in the kubeconfig path ([2b2a610](https://github.com/KevinDeBenedetti/web-check/commit/2b2a610ccbe48a61fec341d36d393ee3cdf744ca)), closes [#91](https://github.com/KevinDeBenedetti/web-check/issues/91) [#92](https://github.com/KevinDeBenedetti/web-check/issues/92) [#93](https://github.com/KevinDeBenedetti/web-check/issues/93) [#95](https://github.com/KevinDeBenedetti/web-check/issues/95)
* ci & dependencies ([2403980](https://github.com/KevinDeBenedetti/web-check/commit/2403980e19e901bfbdbddf0d666ce3c9e05e5911))
* **ci:** correct release-please pull request title pattern ([d3d08af](https://github.com/KevinDeBenedetti/web-check/commit/d3d08af0ab816af64d4cc0db4cb49add8bae7015))
* **cli:** show N/A for a null DNS http_status ([86960a3](https://github.com/KevinDeBenedetti/web-check/commit/86960a339e083e5607ae1346be3bee04259b98a2)), closes [#136](https://github.com/KevinDeBenedetti/web-check/issues/136)
* **db:** manage the schema with Alembic only, single-source the version ([0d90705](https://github.com/KevinDeBenedetti/web-check/commit/0d9070503832568be4d7cd58f19eae7f73890f37))
* **deps:** remove the duplicated sqlalchemy extra left in uv.lock by the merge ([584f9a4](https://github.com/KevinDeBenedetti/web-check/commit/584f9a47cee4d4ccc4972a9b41b9ff954aab51b0))
* for code scanning alert no. 1: Full server-side request forgery ([67ebf43](https://github.com/KevinDeBenedetti/web-check/commit/67ebf4323feb920fc6abc285e235f62cbace1437))
* for code scanning alert no. 13: Workflow does not contain permissions ([c0990c0](https://github.com/KevinDeBenedetti/web-check/commit/c0990c0aa133c3d8a06f6ae586b5e318fdebd875))
* for code scanning alert no. 14: Full server-side request forgery ([4f48124](https://github.com/KevinDeBenedetti/web-check/commit/4f48124611c3ef4d749fedc42ac3624b5b69f9e2))
* format code and suppress ty type checker warning ([0270b24](https://github.com/KevinDeBenedetti/web-check/commit/0270b241aa1af9ce8f55eae878e2e84c6b217a3c))
* **my-check:** give every SARIF result the location code scanning requires ([be6d047](https://github.com/KevinDeBenedetti/web-check/commit/be6d047cdfa468db8b22e9c985a90d357faa29f0)), closes [#59](https://github.com/KevinDeBenedetti/web-check/issues/59)
* **my-check:** read kube-bench JSON around warnings and pick the k3s benchmark ([cd49a08](https://github.com/KevinDeBenedetti/web-check/commit/cd49a0877763f42b4df90b8c2124d7cec6c6c981)), closes [#88](https://github.com/KevinDeBenedetti/web-check/issues/88)
* **my-check:** run only the node checks of kube-bench on worker nodes ([1fe418c](https://github.com/KevinDeBenedetti/web-check/commit/1fe418c9f8e4e04d6e9d6c942f19dbb8f87d3f84)), closes [#88](https://github.com/KevinDeBenedetti/web-check/issues/88)
* refactor code structure for improved readability and maintainability ([b5a3d54](https://github.com/KevinDeBenedetti/web-check/commit/b5a3d544746cde31a370d23f8eaa21c69a4aa596))
* refactor Makefile commands for consistency and improve quick DNS check logic ([ed63d19](https://github.com/KevinDeBenedetti/web-check/commit/ed63d19d7b2fa9fa3977a2d5d6a4cd93d35596f5))
* remove unnecessary extra-files configuration from release-please config ([0d5ac44](https://github.com/KevinDeBenedetti/web-check/commit/0d5ac4423e54ebc0f079989ca3bbdd65e484cc44))
* **security:** validate scan targets on every endpoint, add API key auth ([390096a](https://github.com/KevinDeBenedetti/web-check/commit/390096aaf821c8aedfa44eab573cc708848ee2b9))


### ♻️ Code Refactoring

* restructure CI/CD workflows and enhance Docker setup ([b2b51ec](https://github.com/KevinDeBenedetti/web-check/commit/b2b51ec81531d51d4e85bc820f7e046af3923cf4))
* share the DNS summary in the CLI and reach the host from scanner containers on Linux ([2727ac6](https://github.com/KevinDeBenedetti/web-check/commit/2727ac6286aa3b8f3128b9f055e9a196bc156bb5)), closes [#107](https://github.com/KevinDeBenedetti/web-check/issues/107) [#108](https://github.com/KevinDeBenedetti/web-check/issues/108)


### 📚 Documentation

* document the dependency update workflow and the prek hooks ([0e9078f](https://github.com/KevinDeBenedetti/web-check/commit/0e9078fd10d46065ad335d1cc3325e2d0a9e6911))
* list GitHub and OSV advisories as Renovate's security sources ([cf284e1](https://github.com/KevinDeBenedetti/web-check/commit/cf284e123dc9a8068d9590d6b992f28c646ec4ce))
* remove the security section duplicated by the merge ([adeb813](https://github.com/KevinDeBenedetti/web-check/commit/adeb81371ab194d4e689c39ff572035bbb31287b))
* rewrite .env.example, use port 8000 everywhere ([8a6fd6d](https://github.com/KevinDeBenedetti/web-check/commit/8a6fd6dd4d877a9906001946b94201eac82bae5e))
* update README to reflect actual API endpoints ([fc1defd](https://github.com/KevinDeBenedetti/web-check/commit/fc1defd1af337e337a63f4770af1e4fa6d1dc937))


### ✅ Tests

* add comprehensive tests for all scanner endpoints ([df7f15d](https://github.com/KevinDeBenedetti/web-check/commit/df7f15da858e61f38314501a1ccbe11f4abe2bd1))
* **api:** serve the container test site without a hostname lookup ([2609676](https://github.com/KevinDeBenedetti/web-check/commit/2609676d1111a8725b5b1f9d9e26be93d5b89288)), closes [#108](https://github.com/KevinDeBenedetti/web-check/issues/108)


### 👷 CI/CD

* audit every lockfile with OSV-Scanner and drop the push-based docs sync ([3f8042d](https://github.com/KevinDeBenedetti/web-check/commit/3f8042d6cdc8342324e82680a30982cfcf4a55e9))
* call pr-description from github-workflows main ([72c3106](https://github.com/KevinDeBenedetti/web-check/commit/72c3106bc5265d9552297a13d7d0d378f0824b31))
* **deps:** update github actions ([4b4d4be](https://github.com/KevinDeBenedetti/web-check/commit/4b4d4be3df6ec6e009f3f4859841dffdec65229a))
* **deps:** update github actions ([6213e4c](https://github.com/KevinDeBenedetti/web-check/commit/6213e4c89ebeed11b94ae0f7d036b2dbe681eeae))
* **deps:** update github/codeql-action action to v4.39.6 ([0eb793b](https://github.com/KevinDeBenedetti/web-check/commit/0eb793bae5c9896cdf0dd3f1f6ece979539a0263))
* **deps:** update github/codeql-action action to v4.39.7 ([38e354c](https://github.com/KevinDeBenedetti/web-check/commit/38e354c31830207beceed4bcc6adaed0ece79f14))
* drop the Renovate caller, the shared run in renovate-config covers this repository ([45b685c](https://github.com/KevinDeBenedetti/web-check/commit/45b685cd8028d2c6c8f258980a36b868838d7c61))
* grant deploy-api the permissions cd-docker.yml requests ([dbe95f0](https://github.com/KevinDeBenedetti/web-check/commit/dbe95f0f11dace709e24473d914c7c663639c37e))
* group Dependabot updates, track uv.lock and bump setup-uv to v10.3.2 ([ebfbb71](https://github.com/KevinDeBenedetti/web-check/commit/ebfbb71c18bf7bab5391cb330785807dc03009d4))
* pin pr-description to the github-workflows branch that ships it ([e7a6c80](https://github.com/KevinDeBenedetti/web-check/commit/e7a6c80c63b5ca01f72d2eaf8d393b23ae3c55b1))
* pin setup-uv to a published release, drop the duplicate npm update ([52f3c5c](https://github.com/KevinDeBenedetti/web-check/commit/52f3c5cacfa1b11af8fd23fa5b2a80866129f3de))
* pin the github-workflows refs to the v0.58.0 release ([c199278](https://github.com/KevinDeBenedetti/web-check/commit/c199278cab0af2ff3adafd7162e1d61df18df735)), closes [#129](https://github.com/KevinDeBenedetti/web-check/issues/129)
* **renovate:** skip the scheduled run until the App's client ID is set ([265ec1f](https://github.com/KevinDeBenedetti/web-check/commit/265ec1fbe8087e7c8790cc0e62ae6f77539f4c2e))
* run the scanner integration test on Linux ([c7e9c64](https://github.com/KevinDeBenedetti/web-check/commit/c7e9c64424f4e4d5e8a25a4912e257fc72b919e2)), closes [#113](https://github.com/KevinDeBenedetti/web-check/issues/113)
* update release job permissions for GitHub Actions ([1ea43e8](https://github.com/KevinDeBenedetti/web-check/commit/1ea43e85948dc62560af18299a03858c35e3cf9d))
* use GitHub App token for release-please ([89a498d](https://github.com/KevinDeBenedetti/web-check/commit/89a498ddf3c8f0c3f663294d34a098cc63bb001c))

## [0.1.1](https://github.com/KevinDeBenedetti/web-check/compare/v0.1.0...v0.1.1) (2026-01-13)


### 🚀 Features

* add .gitignore, CODE_OF_CONDUCT.md, CONTRIBUTING.md, LICENSE, SECURITY.md and update Makefile ([f7742e9](https://github.com/KevinDeBenedetti/web-check/commit/f7742e909ba3af0feb722a0ee82566c1858868ff))
* add Button, Card, Checkbox, Input, and Label components for UI consistency ([3b3e31a](https://github.com/KevinDeBenedetti/web-check/commit/3b3e31a7399d1e976efaa4c91ae8e712181a018b))
* add CODE_OF_CONDUCT.md, CONTRIBUTING.md, LICENSE, and SECURITY.md files ([8587893](https://github.com/KevinDeBenedetti/web-check/commit/8587893da53586f8e071f58d343a642402305db4))
* add database integration and initial migration setup ([36c4081](https://github.com/KevinDeBenedetti/web-check/commit/36c40819b661c93734c3899317d170bc1fdb42fe))
* add environment configuration, update .gitignore, and improve type hints in services ([054676d](https://github.com/KevinDeBenedetti/web-check/commit/054676db404c07d4f1a78fb19cbefdc24ae8c314))
* add GitHub Copilot instructions to copilot-instructions.md ([838cb06](https://github.com/KevinDeBenedetti/web-check/commit/838cb06f355628f7f443830207cb5999d39beb21))
* add Release Please configuration and CI/CD workflows for release management ([f888bd7](https://github.com/KevinDeBenedetti/web-check/commit/f888bd7c697c89e1d3db61173a43db3af0934fa1))
* add ScanStats and ScanTimeline components for displaying scan results and progress ([3b3e31a](https://github.com/KevinDeBenedetti/web-check/commit/3b3e31a7399d1e976efaa4c91ae8e712181a018b))
* add Tooltip component for enhanced UI interactions ([c3c7161](https://github.com/KevinDeBenedetti/web-check/commit/c3c71610fc3a9f39793be468404d00e1704c9ea8))
* create reusable Badge component for consistent UI ([3b3e31a](https://github.com/KevinDeBenedetti/web-check/commit/3b3e31a7399d1e976efaa4c91ae8e712181a018b))
* define tool configurations and categories for scanning tools ([3b3e31a](https://github.com/KevinDeBenedetti/web-check/commit/3b3e31a7399d1e976efaa4c91ae8e712181a018b))
* Implement modular report generation for security scanner ([b64503c](https://github.com/KevinDeBenedetti/web-check/commit/b64503c127b55231956d37ac3c5f5f9cacda2493))
* implement SeverityBadge component with improved styling ([3b3e31a](https://github.com/KevinDeBenedetti/web-check/commit/3b3e31a7399d1e976efaa4c91ae8e712181a018b))
* implement ToolSelector component for better tool management in ScanForm ([c3c7161](https://github.com/KevinDeBenedetti/web-check/commit/c3c71610fc3a9f39793be468404d00e1704c9ea8))
* Implement Vigil Security Scanner with multiple scanning modules ([19e7b9a](https://github.com/KevinDeBenedetti/web-check/commit/19e7b9a873f0534395c5b4cab5de82ceb9998a73))
* initialize web application with React, Vite, and Tailwind CSS ([43111b5](https://github.com/KevinDeBenedetti/web-check/commit/43111b5e49e1cf8cd44ca70597d600116acf0a33))
* update README for English localization and improve clarity in error messages ([c3c7161](https://github.com/KevinDeBenedetti/web-check/commit/c3c71610fc3a9f39793be468404d00e1704c9ea8))


### 🐛 Bug Fixes

* **ci:** fix Docker builds for GitHub Actions ([b54c6ab](https://github.com/KevinDeBenedetti/web-check/commit/b54c6ab6fd6be09714a9b1938bf2904afb49a815))
* **ci:** synchronize GitHub Actions workflow with local Makefile ([69b4800](https://github.com/KevinDeBenedetti/web-check/commit/69b4800eefbb86472c75877d495574a5ac3526e8))
* correct indentation in help target of Makefile ([62a3e25](https://github.com/KevinDeBenedetti/web-check/commit/62a3e258bacf8d755ab392c2afcfb29c3e7ba8d0))
* enhance API service with error logging and multiple scan execution ([3b3e31a](https://github.com/KevinDeBenedetti/web-check/commit/3b3e31a7399d1e976efaa4c91ae8e712181a018b))
* refactor and enhance security scanner components ([e9d2ada](https://github.com/KevinDeBenedetti/web-check/commit/e9d2adaa4fc603dce8f3746fd3e6080e61bad245))
* update configuration comments for clarity in settings.conf ([c3c7161](https://github.com/KevinDeBenedetti/web-check/commit/c3c71610fc3a9f39793be468404d00e1704c9ea8))
* update ScanResult component for English localization ([c3c7161](https://github.com/KevinDeBenedetti/web-check/commit/c3c71610fc3a9f39793be468404d00e1704c9ea8))


### ♻️ Code Refactoring

* enhance error messages in sslyze and zap scanner services ([c3c7161](https://github.com/KevinDeBenedetti/web-check/commit/c3c71610fc3a9f39793be468404d00e1704c9ea8))
* improve code readability and formatting across multiple components ([b71fe53](https://github.com/KevinDeBenedetti/web-check/commit/b71fe532917e37bc01d05315fcfdaabdfd6e92ef))
* rename project name ([e8182b5](https://github.com/KevinDeBenedetti/web-check/commit/e8182b5867b9783631b1a310edc419bf82038389))
* rename Vigil Security Scanner to Web-Check Security Scanner ([f3ad2ea](https://github.com/KevinDeBenedetti/web-check/commit/f3ad2eafcd382698ac47fad07bbfa61da42c2abc))
* replace Pyright with Ty for type checking and clean up code ([424915c](https://github.com/KevinDeBenedetti/web-check/commit/424915c130154fb75ca02980692f21ae45df58ac))
* update tool descriptions and categories for consistency in tools.ts ([c3c7161](https://github.com/KevinDeBenedetti/web-check/commit/c3c71610fc3a9f39793be468404d00e1704c9ea8))


### 📚 Documentation

* add md doc ([6c91887](https://github.com/KevinDeBenedetti/web-check/commit/6c918875dfef7cff5c935d278699acddb2872ab4))
