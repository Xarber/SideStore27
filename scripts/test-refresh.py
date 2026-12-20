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
