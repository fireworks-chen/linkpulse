import SwiftUI
import LinkPulseCore

public struct LinkPulseRootView: View {
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var store: LinkPulseControllerStore

    public init(store: LinkPulseControllerStore = LinkPulseControllerStore()) {
        _store = StateObject(wrappedValue: store)
    }

    public var body: some View {
        DeviceListView(store: store)
            .onChange(of: scenePhase) { newPhase in
                store.handleScenePhase(newPhase)
            }
            .onOpenURL { url in
                store.handleIncomingUrl(url)
            }
            .fullScreenCover(
                isPresented: Binding(
                    get: { store.activeSession != nil },
                    set: { isPresented in
                        if !isPresented {
                            store.disconnect()
                        }
                    }
                )
            ) {
                RemoteSessionView(store: store)
            }
            .sheet(isPresented: $store.isPresentingPairingSheet) {
                LanPairingView(
                    store: store,
                    prefilledHost: store.prefilledPairingHost,
                    initialQrUri: store.pendingQrUriFromDeepLink
                )
                .onDisappear {
                    store.prefilledPairingHost = nil
                    store.pendingQrUriFromDeepLink = nil
                }
            }
    }
}

@main
public struct LinkPulseApp: App {
    public init() {}

    public var body: some Scene {
        WindowGroup {
            LinkPulseRootView()
        }
    }
}
