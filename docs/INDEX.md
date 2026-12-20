# SideStore27
Use the SideStore scheme in AltStore.xcodeproj with recursive dependencies and the Xcode version selected in .github/workflows/nightly.yml. The fork combines upstream develop through 452e5f97 with remote operations. Review scope covers the following paths. Other areas have only been inventoried.

- AltStore/AppDelegate.swift starts the database and maintenance. SideStore/AppBootManager.swift verifies local pairing. AltStore/TabBarController.swift coordinates phone tabs and iPad navigation.
- AltStore/My Apps/MyAppsViewController.swift uses fetched results for updates, active, inactive and Other accounts. The last section reuses active cells. Changing accounts refilters the same target. Team ownership comes from a matching profile and falls back to the managed app relationship.
- AltStore/Managing Apps/AppManager.swift reads the installed list and raw profiles in one device session. A leftover profile never establishes installation. A matching profile repairs stale inactive state. Without a profile the local managed state or remote deactivation record applies. Backups can remain visible as inactive. Local reconciliation retains package references because remote installs share Core Data.
- SideStore/Core/Operations/PipelineRunner.swift partitions refresh by team. Each batch gets separate portal caches and a task-local RefreshIdentity. The selected Apple ID stays unchanged. The SideStore batch runs last. Missing packages need import and missing credentials require signing in again. Shortcuts and the widget use local background refresh.
- SideStore/Core/DeviceApi/RemoteDeviceTargeting.swift serializes minimuxer and StikServer operations. DeviceCenterView and wireless pairing omit self advertisements. This Device remains an explicit local destination.
- SideBackup supplies the backup helper, Shared provides common directories and AltWidget supplies the widget. Full helper, source browser, schema migration and widget review remain outside this focused review.

See [testing](TESTING.md), [security](SECURITY.md), [delivery](RELEASES.md), [queue](ACTIVE_TASKS.md) and [verification scope](UADS_REQUIREMENTS.md).
