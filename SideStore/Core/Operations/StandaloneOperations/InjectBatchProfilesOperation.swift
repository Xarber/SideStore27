//
//  InjectBatchProfilesOperation.swift
//  SideStore
//
//  Created by Magesh K on 14/09/26.
//  Copyright © 2026 SideStore. All rights reserved.
//

import Foundation
import CoreData
import SideSign

final class InjectBatchProfilesOperation: BaseStandaloneOperation<StandaloneOperationContext, Void>, @unchecked Sendable {
    let batches: [PendingProfileBatch]
    var onAppCompleted: (@Sendable (String) -> Void)?

    init(
        batches: [PendingProfileBatch],
        context: StandaloneOperationContext,
        onAppCompleted: (@Sendable (String) -> Void)? = nil
    ) throws {
        self.batches = batches
        self.onAppCompleted = onAppCompleted
        try super.init(context: context)
    }

    override func execute(parentProgress: Progress?) async throws {
        let startTime = CFAbsoluteTimeGetCurrent()
        debugLog("[InjectBatchProfilesOperation] execute() started")
        defer {
            let elapsed = CFAbsoluteTimeGetCurrent() - startTime
            debugLog("[InjectBatchProfilesOperation] execute() took: \(String(format: "%.3fs", elapsed))")
        }
        try await super.executePreconditionCheck(parentProgress: parentProgress)

        guard !self.batches.isEmpty else {
            debugLog("[InjectBatchProfilesOperation] No pending profiles collected across batch, skipping")
            return
        }

        debugLog("[InjectBatchProfilesOperation] Running batch injection for \(self.batches.count) app(s)")

        await CellularRefreshManager.shared.turnOffDataIfNeeded()
        let target = DeviceOperationScope.target
        do {
            try await DeviceOperationSession.run(target: target) {
                for batch in self.batches {
                    self.debugLog("[InjectBatchProfilesOperation] Installing \(batch.profiles.count) profile(s) for \(batch.bundleID)...")
                    for profileData in batch.profiles {
                        try await installProvisioningProfiles(profileData)
                    }

                    if let installedApp = batch.app, let dbContext = installedApp.managedObjectContext {
                        self.debugLog("[InjectBatchProfilesOperation] Updating database record for \(batch.bundleID)...")
                        try await dbContext.perform {
                            for data in batch.profiles {
                                guard let profile = try? ALTProvisioningProfile(data: data) else { continue }
                                if profile.bundleIdentifier == installedApp.resignedBundleIdentifier {
                                    installedApp.update(provisioningProfile: profile)
                                }
                                for item in installedApp.appExtensions where item.bundleIdentifier == profile.bundleIdentifier {
                                    item.update(provisioningProfile: profile)
                                }
                            }
                            if let certStatus = batch.certStatus {
                                installedApp.certificateStatus = certStatus
                            }
                            if dbContext.hasChanges {
                                try dbContext.save()
                            }
                        }
                    }

                    self.onAppCompleted?(batch.bundleID)
                    self.debugLog("[InjectBatchProfilesOperation] Successfully processed \(batch.bundleID)")
                }
            }
        } catch {
            await CellularRefreshManager.shared.turnOnDataIfNeeded()
            throw error
        }
        await CellularRefreshManager.shared.turnOnDataIfNeeded()
        debugLog("[InjectBatchProfilesOperation] Batch profile injection completed for all \(self.batches.count) app(s)")
        self.setProgress(100)
    }
}
