Widget + App integration (README)

What I added
- A WidgetKit target skeleton (LockWidget.swift) that writes a pending command into App Group UserDefaults and opens the app with URL polanza.tedee.example://handleWidgetCommand when appropriate.
- Shared helpers (SharedConstants.swift and WidgetCommandManager.swift) that write/read a pending command into the App Group UserDefaults.

Important manual steps you must do in Xcode (I did NOT modify project entitlements to avoid accidental breakage):
1) Add a new Widget target (iOS Widget Extension) named "LockWidget" and include the file LockWidget.swift in that target.
2) In the project Capabilities for both the main app target and the widget extension:
   - Enable App Groups and add the group with identifier: group.polanza.tedee.example (or change the constant in SharedConstants.swift if you prefer a different group id).
   - Enable Background Modes -> "Uses Bluetooth LE accessories" for the main app if you want the app to attempt to maintain a persistent BLE connection.
3) Add an URL Type to the main app Info.plist with the scheme: polanza.tedee.example (so the widget's Link opens the app).
4) Wire the app to process the widget command:
   - In your App's startup (AppDelegate/SceneDelegate or SwiftUI App's onOpenURL), call WidgetCommandManager.consumePendingCommand() and if the pending command is the toggle command, call your existing Tedee SDK function to toggle the lock.
