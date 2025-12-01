import Foundation

final class WidgetCommandManager {
    /// Write a pending toggle command into the shared App Group UserDefaults.
    /// The app should read and consume this key when it wakes/enters foreground or on URL open.
    static func writeToggleCommand(lockId: String?) {
        guard let ud = UserDefaults(suiteName: SharedConstants.appGroup) else { return }
        var dict: [String: Any] = ["cmd": SharedConstants.toggleCommandValue,
                                   "ts": Date().timeIntervalSince1970]
        if let l = lockId { dict["lockId"] = l }
        ud.set(dict, forKey: SharedConstants.widgetPendingKey)
        ud.synchronize()
    }

    /// Atomically read & remove the pending command.
    static func consumePendingCommand() -> [String: Any]? {
        guard let ud = UserDefaults(suiteName: SharedConstants.appGroup) else { return nil }
        guard let d = ud.dictionary(forKey: SharedConstants.widgetPendingKey) else { return nil }
        ud.removeObject(forKey: SharedConstants.widgetPendingKey)
        ud.synchronize()
        return d
    }
}