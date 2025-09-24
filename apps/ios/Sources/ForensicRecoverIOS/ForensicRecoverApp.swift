// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
#if canImport(SwiftUI) && os(iOS)
import SwiftUI

@main
struct ForensicRecoverApp: App {
    var body: some Scene {
        WindowGroup {
            RecoveryRootView()
        }
    }
}
#endif
