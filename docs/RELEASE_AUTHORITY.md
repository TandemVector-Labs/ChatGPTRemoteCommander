# Unified 0.12 release authority

The first integrated Stable target is **v0.12.0**. Remote Commander is one product, with one native Core, one installer/update authority and one installed version per host. The private first-public source staging repository is [TandemVector-Labs/ChatGPTRemoteCommander-v012](https://github.com/TandemVector-Labs/ChatGPTRemoteCommander-v012). Its verified GitHub repository ID is 1477266283 and organization owner ID is 334108004.

The [release train](RELEASE_TRAIN_0.12.md) and [machine-readable manifest](release-train-0.12.json) govern candidate identity and acceptance. Development integration remains separate from the public distribution gate until the exact verified source is imported and qualified. The staging repository does not establish Stable, an authorized installer, a published release or a working fleet.

All source, security, native build, signed provenance, installation/upgrade, profile and owner authorization, runtime, recovery and fleet gates remain mandatory. Never promote a CI artifact by relabeling it, disable protections, overwrite another developer's work or delete the only functioning installation. Preserve private recovery evidence and user state until exact replacement and retirement are independently accepted.

NoPromote remains in effect. See [release admission](RELEASE_0.12.0.md).
