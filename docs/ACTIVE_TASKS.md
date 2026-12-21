# SideStore development queue

| Order | Priority | Request | State and evidence | Next verification |
|---|---|---|---|---|
| SS-01 | High | Sync upstream | Implemented in 005d0c20 and 851ca7f6 through 452e5f97. Fork runner selection retained. | Check develop nightly with pinned submodules. |
| SS-02 | High | Separate sessions and refresh all accounts | Implemented in 35b00aa9 and 0b642aee. Identity scope and legacy fixtures passed. | Requires SS-01 IPA and two Apple IDs for live 2FA and provisioning. |
| SS-03 | High | Active and inactive status plus Other accounts | Implemented in 0b642aee. Section and inventory policy checks passed. | Requires SS-02 and local, nearby and relay targets for UI and uninstall matrix. |
| SS-04 | High | Exclude self | Implemented in cc8ae55d with Xarber/minimuxer 442f0f2. Host and identity fixtures passed. | Verify real rotating Bonjour aliases and relay addresses with SS-01. |
| SS-05 | Normal | Validate integration | Implemented. Nightly 50607554428 succeeded on b2102934. Device validation pending. | Verify the IPA against TESTING.md. |
| SS-06 | High | Remember imported remote apps for individual and bulk refresh | Implemented in b90e7903. Cache fixtures, manifest and Swift parsing passed. | Verify the new nightly and run the physical nearby and StikServer matrix in TESTING.md. |
