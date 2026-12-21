"""Run production Swift policy and task-local identity with fake signing material."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
def part(path, start, end):
    text = (root / path).read_text()
    i = text.index(start)
    return text[i:text.index(end, i)]

policy = part('AltStore/Managing Apps/AppManager.swift', 'enum InventoryPolicy', '// END INVENTORY POLICY')
identity = part('SideStore/Core/Auth/AccountCredentialStore.swift', 'private struct StoredAccountCredentials', '/// Securely keeps')
routes = part('SideStore/Core/DeviceApi/RemoteDeviceTargeting.swift', 'struct LocalDeviceRoutes', 'private struct ResolvedNearbyService')
config = part('SideStore/Core/Anisette/AnisetteConfigManager.swift', 'public struct AnisetteConfig', 'public actor AnisetteConfigManager')
fixtures = """
import Foundation
import Darwin
struct ALTTeam { let identifier: String }
struct Certificate { let data: Data? }
struct ActiveSigningCertificate { let certificate: Certificate; let p12Data: Data; let password: String? }
enum CertificateManager {
    static func parse(_ data: Data, password: String?) throws -> Certificate { Certificate(data: data) }
}
struct Subject { let subject: String }
func parseCertificate(derData: Data) -> Subject {
    Subject(subject: "Organizational Unit=" + String(decoding: derData, as: UTF8.self))
}
enum OperationError: Error { case invalidParameters(String) }
enum AppConstants { enum Anisette { static let defaultClientInfo = ""; static let defaultUserAgent = "" } }
struct AccountCredentialStore {
    static let shared = Self()
    func saveBlob(_ value: String?, identifier: String) {}
}
struct Keychain { static let shared = Self(); let deviceUDID = "LOCAL-ID" }
struct RPPairingFile { let identifier: String }
struct LockdownPairingFile { let udid: String }
enum Mode { case rppairing, lockdown }
struct PairingFileManager {
    static let shared = Self()
    func fetchPairingFile(for mode: Mode) -> String? { nil }
    func parse(content: String, preferred: Mode) throws -> Any { content }
}
"""
checks = """
@main struct Checks {
    static func main() async throws {
        for local in [true, false] {
            for active in [true, false] {
                for profile in [true, false] {
                    precondition(!InventoryPolicy.active(installed: false, local: local, managedActive: active,
                                                         hasProfile: profile, explicitlyInactive: false))
                }
            }
            precondition(InventoryPolicy.active(installed: true, local: local, managedActive: false,
                                                 hasProfile: true, explicitlyInactive: false))
            precondition(!InventoryPolicy.active(installed: true, local: local, managedActive: false,
                                                 hasProfile: false, explicitlyInactive: true))
        }
        precondition(InventoryPolicy.section(active: true, owner: "A", selected: "B") == .other)
        precondition(InventoryPolicy.section(active: false, owner: "A", selected: "B") == nil)
        precondition(InventoryPolicy.section(active: false, owner: "A", selected: "A") == .inactive)
        precondition(InventoryPolicy.owner(profile: "B", stored: "A") == "B")
        precondition(InventoryPolicy.owner(profile: nil, stored: "A") == "A")
        var routes = LocalDeviceRoutes()
        routes.remember(["service-a"])
        precondition(routes.contains(host: "::1%lo0", identifiers: []))
        precondition(routes.contains(host: nil, identifiers: ["native|LOCAL-id"]))
        precondition(routes.contains(host: nil, identifiers: ["SERVICE-A"]))
        precondition(!routes.contains(host: "192.0.2.1", identifiers: ["other"]))
        let legacy = Data(#"{"appleID":"A","adsid":"id","xcodeToken":"fixture"}"#.utf8)
        let decoded = try JSONDecoder().decode(StoredAccountCredentials.self, from: legacy)
        precondition(decoded.adiBlob == nil && decoded.teamID == nil)
        let scopes = try ["A", "B"].map { id in
            let record = StoredAccountCredentials(appleID: id, password: nil, adsid: id, xcodeToken: id,
                certificate: Data(id.utf8), certificatePassword: nil, teamID: id, anisetteID: id)
            precondition((try? RefreshIdentity(team: ALTTeam(identifier: "wrong"), record: record)) == nil)
            var mismatch = record
            mismatch.teamID = nil
            precondition((try? RefreshIdentity(team: ALTTeam(identifier: "wrong"), record: mismatch)) == nil)
            return try RefreshIdentity(team: ALTTeam(identifier: id), record: record)
        }
        await withTaskGroup(of: Void.self) { group in
            for scope in scopes {
                group.addTask {
                    await RefreshIdentity.$current.withValue(scope) {
                        await Task.yield()
                        let current = RefreshIdentity.current!
                        precondition(current.token == scope.team.identifier && current.adiBlob == nil)
                        current.adiBlob = current.adsid
                        await Task.yield()
                        precondition(current.adiBlob == scope.anisetteID && current.certificate.p12Data == Data(current.adsid.utf8))
                    }
                }
            }
        }
        precondition(RefreshIdentity.current == nil && scopes[0].sessionKey != scopes[1].sessionKey)
        print("PASS inventory, sections, local routes, legacy records, mismatched certificates and concurrent identity scopes")
    }
}
"""
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp) / 'Checks.swift'
    path.write_text('\n'.join([fixtures, config, policy, identity, routes, checks]))
    subprocess.run(['swiftc', '-parse-as-library', str(path), '-o', tmp + '/checks'], check=True)
    subprocess.run([tmp + '/checks'], check=True)

# Exercise the install handoff and real payload pruning in a disposable directory.
ops = 'SideStore/Core/Operations/PipelineOperations/'
installer = ops + 'InstallAppOperation.swift'
model = 'AltStore/Core/Model/InstalledApp.swift'
source = (root / installer).read_text()
assert source.index('try await installIPA(bundleID)') < source.index('if !isInstallingOnThisDevice && installedApp.isDiscoveredRemoteApp')
handoff = part(installer, 'if !isInstallingOnThisDevice && installedApp.isDiscoveredRemoteApp', '// Once the device confirms')
attach = part(installer, 'guard let appBundleFingerprint = context.appBundleFingerprint', 'let teamPredicate')
cache = part(ops + 'CacheAppOperation.swift', 'static func pruneUnusedCaches', '\n}')
urls = part(model, 'class func payloadDirectoryURL', 'class func installedAppUTI')
lookup = part(model, 'var directoryURL: URL {\n        return InstalledApp.', 'var refreshedIPAURL')
status = part(model, 'public var isDiscoveredRemoteApp', '/* Transient */')
test = """
import Foundation
enum OperationError: Error { case invalidParameters(String) }
enum CertificateStatus { case valid(isCrossSigned: Bool), expired, revoked }
enum SideStore { static func debugLog(_ message: String) {} }
final class InstalledApp {
    static let appsDirectoryURL = URL(fileURLWithPath: CommandLine.arguments[1])
    var certificateStatusRaw: String? = "remoteDiscovered"
    var bundleIdentifier = "example.team"
    var resignedBundleIdentifier = "example.team"
    var appBundleFingerprint: String?
    var customBundleIdentifier: String?
    var useMainProfile = false
    var isActive = false
    var appExtensions = [String]()
    func update(resignedAppBundle: BundleInfo, certificateSerialNumber: String?, storeBuildVersion: String?) {}
""" + status + urls + lookup + cache + """
}
struct BundleInfo { let bundleIdentifier: String }
struct Certificate { let serialNumber: String }
final class Fixture {
    var context: Fixture { self }
    var bundleIdentifier = "example"
    var appBundleFingerprint: String? = "cached"
    var overrideSigningCertificate: Certificate?
    var targetCertStatus: CertificateStatus?
    var customBundleIdentifier: String?
    var useMainProfile = false
    func attachPackage(to installedApp: InstalledApp, in db: Int, resignedAppBundle: BundleInfo,
                       storeBuildVersion: String?, authTeam: Int) throws {
""" + attach + """
    }
    func fetchOrCreateExtensions(for app: BundleInfo, installedApp: InstalledApp, in db: Int) throws -> [String] { ["widget"] }
    func confirm(_ installedApp: InstalledApp, _ signedID: String) throws {
        let isInstallingOnThisDevice = false, backgroundContext = 1, authTeam = 2
        let storeBuildVersion: String? = nil
        let resignedAppBundle = BundleInfo(bundleIdentifier: signedID)
""" + handoff + """
    }
}
let app = InstalledApp(), fixture = Fixture()
do { try fixture.confirm(app, "example.other"); fatalError() } catch {}
fixture.appBundleFingerprint = nil
do { try fixture.confirm(app, "example.team"); fatalError() } catch {}
precondition(app.isDiscoveredRemoteApp && app.appBundleFingerprint == nil)
fixture.appBundleFingerprint = "cached"
for signature in ["cached", "unused"] {
    try FileManager.default.createDirectory(at: InstalledApp.payloadURL(forSignature: signature), withIntermediateDirectories: true)
}
try fixture.confirm(app, "example.team")
precondition(!app.isDiscoveredRemoteApp && !app.isActive && app.bundleIdentifier == "example")
precondition(app.appExtensions == ["widget"] && app.resignedBundleIdentifier == "example.team")
fixture.appBundleFingerprint = "other"
app.isActive = true
try fixture.confirm(app, "example.team")
precondition(app.isActive && app.appBundleFingerprint == "cached")
InstalledApp.pruneUnusedCaches(activeSignatures: [app.appBundleFingerprint!], activeBundleIDs: ["example.team"]) { _ in false }
precondition(app.fileURL.path == InstalledApp.payloadURL(forSignature: "cached").path)
precondition(!FileManager.default.fileExists(atPath: InstalledApp.payloadURL(forSignature: "unused").path))
print("PASS remote import, mismatches, missing fingerprint, local isolation and cache retention")
"""
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp) / 'Cache.swift'
    path.write_text(test)
    subprocess.run(['swift', str(path), tmp + '/Apps'], check=True)
