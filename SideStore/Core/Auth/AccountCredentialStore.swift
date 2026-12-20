import CoreData
import Foundation
import SideSign

private struct StoredAccountCredentials: Codable {
    let appleID: String
    let password: String?
    let adsid: String
    let xcodeToken: String
    let certificate: Data?
    let certificatePassword: String?
    var teamID: String?
    var anisetteID: String?
    var adiBlob: String?
    var headers: AnisetteConfig?
}

// Inherited by structured pipeline tasks. No global Apple ID change during Refresh All.
final class RefreshIdentity: @unchecked Sendable {
    @TaskLocal static var current: RefreshIdentity?
    let team: ALTTeam
    let certificate: ActiveSigningCertificate
    let adsid: String
    let token: String
    let anisetteID: String
    let headers: AnisetteConfig
    let sessionKey = UUID().uuidString
    private let lock = NSLock()
    private var blob: String?
    var adiBlob: String? {
        get { lock.withLock { blob } }
        set {
            lock.withLock { blob = newValue }
            AccountCredentialStore.shared.saveBlob(newValue, identifier: anisetteID)
        }
    }

    fileprivate init(team: ALTTeam, record: StoredAccountCredentials) throws {
        guard let data = record.certificate, let identifier = record.anisetteID,
              record.teamID == nil || record.teamID == team.identifier else {
            throw OperationError.invalidParameters("Sign in again for team \(team.identifier) to restore its signing identity.")
        }
        let cert = try CertificateManager.parse(data, password: record.certificatePassword)
        if let der = cert.data {
            let subject = parseCertificate(derData: der).subject
            if let ou = subject.components(separatedBy: ", ").first(where: { $0.hasPrefix("Organizational Unit=") }),
               String(ou.dropFirst("Organizational Unit=".count)) != team.identifier {
                throw OperationError.invalidParameters("The saved signing certificate belongs to another team. Sign in again for team \(team.identifier).")
            }
        }
        self.certificate = ActiveSigningCertificate(certificate: cert, p12Data: data, password: record.certificatePassword)
        self.team = team
        self.adsid = record.adsid
        self.token = record.xcodeToken
        self.anisetteID = identifier
        self.blob = record.adiBlob
        self.headers = record.headers ?? AnisetteConfig(clientInfo: AppConstants.Anisette.defaultClientInfo,
                                                       userAgent: AppConstants.Anisette.defaultUserAgent)
    }
}

/// Securely keeps credentials per developer account. Selecting an account does
/// not alter the selected command target, and selecting a device does not alter
/// the account.
final class AccountCredentialStore: @unchecked Sendable {
    static let shared = AccountCredentialStore()
    private let lock = NSLock()

    private init() {}

    func captureCurrentAccount(identifier: String, teamID: String? = nil) {
        guard let appleID = Keychain.shared.appleIDEmailAddress,
              let adsid = Keychain.shared.appleIDAdsid,
              let token = Keychain.shared.appleIDXcodeToken else { return }
        lock.withLock {
            var records = load()
            let previous = records[identifier]
            guard previous == nil || previous?.adsid == adsid else { return }
            let candidateID = Keychain.shared.identifier ?? previous?.anisetteID
            let duplicate = candidateID != nil && records.contains {
                $0.key != identifier && $0.value.anisetteID == candidateID
            }
            let anisetteID = duplicate ? UUID().uuidString : (candidateID ?? UUID().uuidString)
            if duplicate { Keychain.shared.adiPb = nil }
            if Keychain.shared.identifier != anisetteID { Keychain.shared.identifier = anisetteID }
            records[identifier] = StoredAccountCredentials(
                appleID: appleID,
                password: Keychain.shared.appleIDPassword,
                adsid: adsid,
                xcodeToken: token,
                certificate: Keychain.shared.signingCertificate,
                certificatePassword: Keychain.shared.signingCertificatePassword,
                teamID: teamID ?? previous?.teamID,
                anisetteID: anisetteID,
                adiBlob: Keychain.shared.adiPb,
                headers: AnisetteConfigManager.shared.loadConfig()
            )
            save(records)
        }
    }

    func captureActiveAccount() async {
        guard preparedEmail == nil else { return }
        let context = DatabaseManager.shared.persistentContainer.newBackgroundContext()
        await context.perform {
            guard let account = DatabaseManager.shared.activeAccount(in: context),
                  let team = DatabaseManager.shared.activeTeam(in: context),
                  team.account == account,
                  let email = Keychain.shared.appleIDEmailAddress,
                  account.appleID.caseInsensitiveCompare(email) == .orderedSame else { return }
            self.captureCurrentAccount(identifier: account.identifier, teamID: team.identifier)
        }
    }

    func hasCredentials(for identifier: String) -> Bool {
        lock.withLock { load()[identifier] != nil }
    }

    private var pendingEmail: String?
    private var preparedEmail: String? { lock.withLock { pendingEmail } }

    func finishSignIn() { lock.withLock { pendingEmail = nil } }

    func prepareSignIn(email: String) throws {
        if preparedEmail?.caseInsensitiveCompare(email) == .orderedSame { return }
        if let current = Keychain.shared.appleIDEmailAddress,
           current.caseInsensitiveCompare(email) == .orderedSame, preparedEmail == nil {
            AuthManager.shared.invalidateCachedAuthentication()
            return
        }
        let saved = lock.withLock { load().values.first { $0.appleID.caseInsensitiveCompare(email) == .orderedSame } }
        AuthManager.shared.invalidateCachedAuthentication()
        let parsed = try (saved?.certificate).map { try CertificateManager.parse($0, password: saved?.certificatePassword) }
        if let parsed { try CertificateManager.shared.setActiveCertificate(parsed) }
        else { CertificateManager.shared.clearActiveCertificate() }
        if let headers = saved?.headers { AnisetteConfigManager.shared.saveConfig(headers) }
        else if Keychain.shared.appleIDEmailAddress != nil { AnisetteConfigManager.shared.resetToDefaults() }
        Keychain.shared.identifier = saved?.anisetteID ?? UUID().uuidString
        Keychain.shared.adiPb = saved?.adiBlob
        lock.withLock { pendingEmail = email }
        AnisetteDataManager.shared.clearCache()
    }

    func forgetActiveAccount() async {
        guard let id = await currentAccountIdentifier() else { return }
        lock.withLock {
            var records = load()
            records.removeValue(forKey: id)
            save(records)
        }
    }

    fileprivate func saveBlob(_ value: String?, identifier: String) {
        lock.withLock {
            var records = load()
            guard let key = records.first(where: { $0.value.anisetteID == identifier })?.key else { return }
            records[key]?.adiBlob = value
            save(records)
            if Keychain.shared.identifier == identifier { Keychain.shared.adiPb = value }
        }
    }

    func identity(for teamID: String) async throws -> RefreshIdentity {
        guard !teamID.isEmpty else {
            throw OperationError.invalidParameters("No signing team was found for this app. Import its IPA or sign in again.")
        }
        let context = DatabaseManager.shared.persistentContainer.newBackgroundContext()
        return try await context.perform {
            guard let team = Team.first(satisfying: NSPredicate(format: "identifier == %@", teamID), in: context),
                  let account = team.account else { throw OperationError.notAuthenticated }
            let record = try self.lock.withLock {
                var records = self.load()
                guard var saved = records[account.identifier],
                      saved.appleID.caseInsensitiveCompare(account.appleID) == .orderedSame else {
                    throw OperationError.invalidParameters("Sign in again for team \(teamID) before refreshing its apps.")
                }
                if saved.anisetteID == nil {
                    saved.anisetteID = UUID().uuidString
                    saved.adiBlob = nil
                    records[account.identifier] = saved
                    self.save(records)
                }
                return saved
            }
            return try RefreshIdentity(team: ALTTeam(identifier: team.identifier, name: team.name, type: team.type), record: record)
        }
    }

    func activate(identifier: String, captureOutgoing: Bool = true) async throws {
        if captureOutgoing { await captureActiveAccount() }
        guard let record = lock.withLock({ load()[identifier] }) else { throw OperationError.notAuthenticated }
        if let data = record.certificate { _ = try CertificateManager.parse(data, password: record.certificatePassword) }
        let context = DatabaseManager.shared.persistentContainer.newBackgroundContext()
        let isFree = try await context.perform {
            let accounts = try context.fetch(Account.fetchRequest())
            guard let selected = accounts.first(where: { $0.identifier == identifier }) else {
                throw OperationError.notAuthenticated
            }
            accounts.forEach { $0.isActiveAccount = ($0 == selected) }
            let teams = try context.fetch(Team.fetchRequest())
            let selectedTeams = teams.filter { $0.account == selected }
            guard let selectedTeam = selectedTeams.first(where: { $0.identifier == record.teamID })
                    ?? (record.teamID == nil && selectedTeams.count == 1 ? selectedTeams.first : nil) else { throw OperationError.notAuthenticated }
            teams.forEach { $0.isActiveTeam = ($0 == selectedTeam) }
            try context.save()
            return selectedTeam.type == .free
        }
        let limitApplies = ProcessInfo().sparseRestorePatched != UserDefaults.standard.isAppLimitDisabled
        UserDefaults.standard.activeAppsLimit = isFree && limitApplies ? InstalledApp.freeAccountActiveAppsLimit : nil
        Keychain.shared.appleIDEmailAddress = record.appleID
        Keychain.shared.appleIDPassword = record.password
        Keychain.shared.appleIDAdsid = record.adsid
        Keychain.shared.appleIDXcodeToken = record.xcodeToken
        Keychain.shared.signingCertificate = record.certificate
        Keychain.shared.signingCertificatePassword = record.certificatePassword
        if let headers = record.headers { AnisetteConfigManager.shared.saveConfig(headers) }
        else { AnisetteConfigManager.shared.resetToDefaults() }
        Keychain.shared.identifier = record.anisetteID ?? UUID().uuidString
        Keychain.shared.adiPb = record.adiBlob
        AnisetteDataManager.shared.clearCache()
        AuthManager.shared.invalidateCachedAuthentication()
        try CertificateManager.shared.loadActiveCertificate()
        await DatabaseManager.shared.viewContext.perform {
            DatabaseManager.shared.viewContext.refreshAllObjects()
        }
        NotificationCenter.default.post(name: .signingAccountDidChange, object: identifier)
    }

    func availableAccounts() async -> [(identifier: String, appleID: String, isActive: Bool)] {
        let context = DatabaseManager.shared.persistentContainer.newBackgroundContext()
        return await context.perform {
            let accounts = (try? context.fetch(Account.fetchRequest())) ?? []
            return accounts.map { ($0.identifier, $0.appleID, $0.isActiveAccount) }
                .filter { self.hasCredentials(for: $0.identifier) }
                .sorted { $0.appleID.localizedCaseInsensitiveCompare($1.appleID) == .orderedAscending }
        }
    }

    func currentAccountIdentifier() async -> String? {
        let context = DatabaseManager.shared.persistentContainer.newBackgroundContext()
        return await context.perform { DatabaseManager.shared.activeAccount(in: context)?.identifier }
    }

    private func load() -> [String: StoredAccountCredentials] {
        guard let data = Keychain.shared.accountCredentialRecords,
              let records = try? JSONDecoder().decode([String: StoredAccountCredentials].self, from: data) else { return [:] }
        return records
    }

    private func save(_ records: [String: StoredAccountCredentials]) {
        guard let data = try? JSONEncoder().encode(records) else { return }
        Keychain.shared.accountCredentialRecords = data
    }
}
