import SwiftUI

@main
struct GhidraIOSApp: App {
    @StateObject private var analysis = AnalysisService()
    var body: some Scene {
        WindowGroup { RootView().environmentObject(analysis) }
    }
}
