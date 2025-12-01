import UIKit
import LocalAuthentication

// Call this from application(_:open:options:) or SwiftUI .onOpenURL
func handleWidgetURLOpen() {
    // Consume any pending command
    if let cmd = WidgetCommandManager.consumePendingCommand(), let value = cmd["cmd"] as? String, value == SharedConstants.toggleCommandValue {
        // Optionally require Local Authentication
        let context = LAContext()
        var error: NSError?
        if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) {
            context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Autentica per aprire il portone") { success, authErr in
                if success {
                    // Qui chiama la funzione del Tedee SDK per toggle del lock (es. TedeeManager.shared.toggle(lockId: ...))
                    // Esempio (sostituisci con la tua API):
                    // TedeeManager.shared.toggleDefaultLock()
                } else {
                    // auth failed — gestisci UI/errore
                }
            }
        } else {
            // fallback: no biometrics available, procede comunque o richiede passcode
            // TedeeManager.shared.toggleDefaultLock()
        }
    }
}