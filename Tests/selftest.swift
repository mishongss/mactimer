import AppKit

/// 창을 화면에 띄우지 않고 짧은 제한 시간으로 전체 흐름을 확인한다. (./test.sh)
func startTests(_ app: AppDelegate, output: URL) {
    func check(_ name: String, _ ok: Bool) {
        print(ok ? "PASS" : "FAIL", name)
        if !ok { exit(1) }
    }
    func snapshot(_ window: NSWindow?, _ name: String) {
        guard let view = window?.contentView else { return check("snapshot \(name)", false) }
        view.layoutSubtreeIfNeeded()
        let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds)!
        view.cacheDisplay(in: view.bounds, to: rep)
        try! rep.representation(using: .png, properties: [:])!.write(to: output.appendingPathComponent(name + ".png"))
    }
    let m = app.model
    // 실제 macOS처럼, 화면 모드가 바뀌는 도중에 화면 변경 알림을 보낸다.
    var current: NSApplication.PresentationOptions = []
    app.setPresentation = { options in
        guard options != current else { return }
        current = options
        NotificationCenter.default.post(name: NSApplication.didChangeScreenParametersNotification, object: nil)
    }
    func visible() -> (locks: Int, timers: Int) {
        let shown = NSApp.windows.filter(\.isVisible)
        return (shown.filter { $0 is LockWindow }.count, shown.filter { $0 is NSPanel }.count)
    }
    Task { @MainActor in
        func wait(_ s: Double) async { try? await Task.sleep(nanoseconds: UInt64(s * 1e9)) }
        await wait(0.5)
        check("first launch asks for a password", m.phase == .setup)
        snapshot(app.lockWindows.first, "setup")
        m.setPassword("12", "12"); check("short password rejected", m.phase == .setup)
        m.setPassword("1234", "1235"); check("mismatch rejected", m.phase == .setup)
        m.setPassword("1234", "1234"); check("password saved, locked", m.phase == .locked)
        check("cannot terminate without password", app.applicationShouldTerminate(NSApp) == .terminateCancel)
        m.unlock("9999"); check("wrong password stays locked", m.phase == .locked)
        await wait(0.3); snapshot(app.lockWindows.first, "locked")
        m.unlock("1234"); check("correct password starts", m.phase == .running && app.timerPanel != nil)
        check("lock windows removed", app.lockWindows.isEmpty)
        await wait(1.4)
        check("time is counted", m.used > 1 && abs(m.used + m.remaining - sessionLimit) < 0.001)
        let screen = NSScreen.screens[0].frame.size, panel = app.timerPanel!.frame.size
        check("timer covers a quarter of the screen",
              abs(panel.width * panel.height / (screen.width * screen.height) - 0.25) < 0.01)
        check("no alarm before the warning", !app.alarm.isRinging)
        snapshot(app.timerPanel, "timer")
        await wait(1.2); snapshot(app.timerPanel, "warning")
        check("warning alarm rings", app.alarm.isRinging)
        await wait(2)
        check("locks when time is up", m.phase == .locked && m.timeUp && !app.lockWindows.isEmpty)
        check("time-up alarm rings", app.alarm.isRinging)
        let count = app.alarm.playCount
        await wait(1); check("time-up alarm repeats", app.alarm.playCount > count)
        snapshot(app.lockWindows.first, "timeup")
        m.unlock("0000"); check("wrong password keeps the alarm on", app.alarm.isRinging)
        m.unlock("1234"); check("new session starts from zero", m.phase == .running && m.used == 0)
        check("correct password stops the alarm", !app.alarm.isRinging)
        m.lockNow(); check("lock now without alarm", m.phase == .locked && !app.alarm.isRinging)
        check("alarm sounds exist", NSSound(named: "Glass") != nil && NSSound(named: "Ping") != nil)
        for _ in 1...6 {
            m.unlock("1234"); check("one timer, no lock window", visible() == (0, 1))
            m.lockNow(); check("one lock window, no timer", visible() == (1, 0))
        }
        for _ in 0..<maxFailures { m.unlock("0000") }
        m.unlock("1234"); check("blocked after repeated failures", m.phase == .locked)
        print("ALL PASSED")
        exit(0)
    }
}
