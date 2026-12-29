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
        let content = view.bitmapImageRepForCachingDisplay(in: view.bounds)!
        view.cacheDisplay(in: view.bounds, to: content)
        // 투명도를 볼 수 있도록 왼쪽은 흰색, 오른쪽은 어두운 배경 위에 그린다.
        let image = NSImage(size: view.bounds.size, flipped: false) { rect in
            NSColor.white.setFill(); rect.fill()
            NSColor.darkGray.setFill(); NSRect(x: rect.midX, y: 0, width: rect.width / 2, height: rect.height).fill()
            return content.draw(in: rect)
        }
        let rep = NSBitmapImageRep(data: image.tiffRepresentation!)!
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
        check("no login item before setup", !FileManager.default.fileExists(atPath: app.loginItem.file.path))
        snapshot(app.lockWindows.first, "setup")
        m.setPassword("12", "12"); check("short password rejected", m.phase == .setup)
        m.setPassword("1234", "1235"); check("mismatch rejected", m.phase == .setup)
        m.setPassword("1234", "1234"); check("password saved, locked", m.phase == .locked)
        let agent = NSDictionary(contentsOf: app.loginItem.file)
        check("starts at login after setup", agent?["RunAtLoad"] as? Bool == true
              && agent?["ProgramArguments"] as? [String] == ["/Applications/맥타이머.app/Contents/MacOS/MacTimer"])
        check("not registered outside Applications",
              !LoginItem(bundlePath: "/Volumes/맥타이머/맥타이머.app", home: "/Users/x").isInstalled)
        check("cannot terminate without password", app.applicationShouldTerminate(NSApp) == .terminateCancel)
        m.unlock("9999"); check("wrong password stays locked", m.phase == .locked)
        await wait(0.3); snapshot(app.lockWindows.first, "locked")
        m.unlock("1234"); check("correct password asks for the time", m.phase == .choosing && app.timerPanel == nil)
        await wait(0.3); snapshot(app.lockWindows.first, "choose")
        m.adjustLimit(by: limitStep); check("time can be raised", m.limit == 304)
        m.adjustLimit(by: 1e6); check("time has a maximum", m.limit == 180 * 60)
        m.adjustLimit(by: -1e6); check("time has a minimum", m.limit == limitRange.lowerBound)
        m.lockNow(); check("cancel locks again", m.phase == .locked)
        m.start(); check("cannot start without the password", m.phase == .locked)
        m.adjustLimit(by: limitStep); check("cannot change time while locked", m.limit == defaultLimit)
        m.unlock("1234"); m.adjustLimit(by: 1800); m.start()
        check("chosen time is used", m.phase == .running && m.remaining == 1804)
        m.adjustLimit(by: limitStep); check("cannot change time while running", m.limit == 1804)
        m.lockNow(); m.unlock("1234"); check("next time starts from the default", m.limit == defaultLimit)
        m.start(); check("correct password starts", m.phase == .running && app.timerPanel != nil)
        check("lock windows removed", app.lockWindows.isEmpty)
        await wait(1.4)
        check("time is counted", m.used > 1 && abs(m.used + m.remaining - m.limit) < 0.001)
        let screen = NSScreen.screens[0].frame.size, panel = app.timerPanel!
        check("timer is small", panel.frame.width * panel.frame.height < screen.width * screen.height * 0.02)
        check("timer is see-through", !panel.isOpaque && panel.backgroundColor == .clear)
        let view = panel.contentView as! TimerView, top = panel.frame.maxY
        snapshot(panel, "timer")
        view.setHovering(true)
        check("hover opens downward", panel.frame.height > 60 && abs(panel.frame.maxY - top) < 0.01)
        snapshot(panel, "timer-hover")
        view.setHovering(false)
        check("closes again", panel.frame.height < 50 && abs(panel.frame.maxY - top) < 0.01)
        check("no alarm before the warning", !app.alarm.isRinging)
        await wait(1.2); snapshot(app.timerPanel, "warning")
        check("warning alarm rings", app.alarm.isRinging)
        await wait(2)
        check("locks when time is up", m.phase == .locked && m.timeUp && !app.lockWindows.isEmpty)
        check("time-up alarm rings", app.alarm.isRinging)
        let count = app.alarm.playCount
        await wait(1); check("time-up alarm repeats", app.alarm.playCount > count)
        snapshot(app.lockWindows.first, "timeup")
        m.unlock("0000"); check("wrong password keeps the alarm on", app.alarm.isRinging)
        m.unlock("1234"); m.start(); check("new session starts from zero", m.phase == .running && m.used == 0)
        check("correct password stops the alarm", !app.alarm.isRinging)
        m.lockNow(); check("lock now without alarm", m.phase == .locked && !app.alarm.isRinging)
        check("alarm sounds exist", NSSound(named: "Glass") != nil && NSSound(named: "Ping") != nil)
        m.unlock("1234"); m.start(); app.timerPanel!.setFrameOrigin(NSPoint(x: 100, y: 200)); m.lockNow()
        m.unlock("1234"); m.start(); check("moved position is kept", app.timerPanel!.frame.origin == NSPoint(x: 100, y: 200))
        m.lockNow()
        for _ in 1...6 {
            m.unlock("1234"); check("one chooser", visible() == (1, 0))
            m.start(); check("one timer, no lock window", visible() == (0, 1))
            m.lockNow(); check("one lock window, no timer", visible() == (1, 0))
        }
        for _ in 0..<maxFailures { m.unlock("0000") }
        m.unlock("1234"); check("blocked after repeated failures", m.phase == .locked)
        print("ALL PASSED")
        exit(0)
    }
}
