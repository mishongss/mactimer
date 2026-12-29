import AppKit
import CommonCrypto
import Security

// MARK: - 설정

/// 시간 선택 화면에 처음 나오는 시간과, 고를 수 있는 범위(초).
#if TEST
let defaultLimit: TimeInterval = 4
let limitRange: ClosedRange<TimeInterval> = 4...(180 * 60)
#else
let defaultLimit: TimeInterval = 10 * 60
let limitRange: ClosedRange<TimeInterval> = (5 * 60)...(180 * 60)
#endif
let limitStep: TimeInterval = 5 * 60
/// 시간을 고르지 않고 이만큼 지나면 다시 잠근다.
let choosingTimeout: TimeInterval = 60
let maxFailures = 5
let failureDelay: TimeInterval = 30

/// 부팅 후 흐른 시간. 시계를 바꿔도 영향을 받지 않고, 잠자기 중에는 멈춘다.
func now() -> TimeInterval { ProcessInfo.processInfo.systemUptime }

// MARK: - 암호 저장 (원문 대신 솔트 + PBKDF2 해시만 저장)

struct PasswordStore {
    let file: URL

    static var standard: PasswordStore {
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("MacTimer")
        return PasswordStore(file: dir.appendingPathComponent("password"))
    }

    var isSet: Bool { FileManager.default.fileExists(atPath: file.path) }

    func save(_ password: String) throws {
        var salt = Data(count: 16)
        let status = salt.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
        guard status == errSecSuccess else { throw CocoaError(.fileWriteUnknown) }
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try (salt + Self.hash(password, salt: salt)).write(to: file, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    }

    func matches(_ password: String) -> Bool {
        guard let data = try? Data(contentsOf: file), data.count == 48 else { return false }
        return Self.hash(password, salt: Data(data.prefix(16))) == Data(data.suffix(32))
    }

    private static func hash(_ password: String, salt: Data) -> Data {
        var out = [UInt8](repeating: 0, count: 32)
        let status = CCKeyDerivationPBKDF(
            CCPBKDFAlgorithm(kCCPBKDF2), password, password.utf8.count,
            [UInt8](salt), salt.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), 200_000, &out, out.count)
        precondition(status == kCCSuccess)
        return Data(out)
    }
}

// MARK: - 상태

final class Model {
    enum Phase { case setup, locked, choosing, running }

    private(set) var phase: Phase
    private(set) var used: TimeInterval = 0
    private(set) var limit = defaultLimit
    private(set) var timeUp = false
    var message = "" { didSet { onMessage?() } }

    var onMessage: (() -> Void)?
    var onPhaseChange: (() -> Void)?
    var onWarning: (() -> Void)?
    var onTimeUp: (() -> Void)?
    var onQuit: (() -> Void)?

    private let store: PasswordStore
    private var startedAt: TimeInterval = 0
    private var choosingSince: TimeInterval = 0
    private var warned = false
    private var failures = 0
    private var blockedUntil: TimeInterval = 0

    init(store: PasswordStore) {
        self.store = store
        phase = store.isSet ? .locked : .setup
    }

    var remaining: TimeInterval { max(0, limit - used) }
    var warningTime: TimeInterval { min(60, limit / 2) }

    func setPassword(_ first: String, _ second: String) {
        guard phase == .setup else { return }
        guard first.count >= 4 else { message = "암호는 4자 이상으로 정해 주세요."; return }
        guard first == second else { message = "두 암호가 서로 달라요."; return }
        do {
            try store.save(first)
            message = ""
            change(to: .locked)
        } catch {
            message = "암호를 저장하지 못했어요: \(error.localizedDescription)"
        }
    }

    func unlock(_ password: String) {
        guard phase == .locked, check(password) else { return }
        limit = defaultLimit
        choosingSince = now()
        change(to: .choosing)
    }

    func adjustLimit(by delta: TimeInterval) {
        guard phase == .choosing else { return }
        limit = min(max(limit + delta, limitRange.lowerBound), limitRange.upperBound)
        choosingSince = now()
    }

    func start() {
        guard phase == .choosing else { return }
        used = 0
        warned = false
        timeUp = false
        startedAt = now()
        change(to: .running)
    }

    func quit(_ password: String) {
        if phase == .setup || check(password) { onQuit?() }
    }

    func lockNow() {
        guard phase == .running || phase == .choosing else { return }
        change(to: .locked)
    }

    func tick() {
        if phase == .choosing, now() - choosingSince > choosingTimeout { lockNow() }
        guard phase == .running else { return }
        used = min(limit, now() - startedAt)
        if remaining <= 0 {
            timeUp = true
            change(to: .locked)
            onTimeUp?()
        } else if remaining <= warningTime, !warned {
            warned = true
            onWarning?()
        }
    }

    private func check(_ password: String) -> Bool {
        let wait = blockedUntil - now()
        guard wait <= 0 else {
            message = "\(Int(wait.rounded(.up)))초 뒤에 다시 시도해 주세요."
            return false
        }
        guard !password.isEmpty else { message = "암호를 입력해 주세요."; return false }
        if store.matches(password) {
            failures = 0
            message = ""
            return true
        }
        failures += 1
        if failures >= maxFailures {
            failures = 0
            blockedUntil = now() + failureDelay
            message = "여러 번 틀렸어요. \(Int(failureDelay))초 뒤에 다시 시도해 주세요."
        } else {
            message = "암호가 맞지 않아요."
        }
        return false
    }

    private func change(to new: Phase) {
        phase = new
        onPhaseChange?()
    }
}

// MARK: - 알람

/// 시스템 소리를 일정한 간격으로 정해진 횟수만큼 울린다.
final class Alarm {
    private(set) var playCount = 0
    private var times = 0
    private var sound: NSSound?
    private var timer: Timer?
    var isRinging: Bool { timer != nil }

    func ring(_ name: String, times: Int, every interval: TimeInterval) {
        stop()
        sound = NSSound(named: name)
        #if TEST
        sound?.volume = 0
        #endif
        playCount = 0
        play()
        self.times = times
        let timer = Timer(timeInterval: interval, target: self, selector: #selector(next), userInfo: nil, repeats: true)
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
    }

    func stop() {
        timer?.invalidate()
        timer = nil
        sound?.stop()
    }

    @objc private func next() {
        if playCount >= times { stop() } else { play() }
    }

    private func play() {
        sound?.stop()
        if sound?.play() != true { NSSound.beep() }
        playCount += 1
    }
}

// MARK: - 로그인할 때 자동 시작

/// 구형 macOS에서도 되도록 사용자 LaunchAgent를 쓴다. 앱을 지우면 아무것도 실행되지 않는다.
struct LoginItem {
    static let label = "local.mactimer"
    var bundlePath = Bundle.main.bundlePath
    var home = NSHomeDirectory()

    var file: URL { URL(fileURLWithPath: home).appendingPathComponent("Library/LaunchAgents/\(Self.label).plist") }

    /// 설치 디스크나 임시 위치에서 실행했을 때는 등록하지 않는다.
    var isInstalled: Bool { bundlePath.hasPrefix("/Applications/") || bundlePath.hasPrefix(home + "/Applications/") }

    func enable() throws {
        let plist: [String: Any] = [
            "Label": Self.label,
            "ProgramArguments": [bundlePath + "/Contents/MacOS/MacTimer"],
            "RunAtLoad": true,
            "AssociatedBundleIdentifiers": Self.label,
        ]
        let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        if (try? Data(contentsOf: file)) == data { return }
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try data.write(to: file, options: .atomic)
    }
}

// MARK: - 화면

func clock(_ seconds: Int) -> String { String(format: "%02d:%02d", seconds / 60, seconds % 60) }

func label(_ text: String = "", size: CGFloat, bold: Bool = false, color: NSColor = .white) -> NSTextField {
    let field = NSTextField()
    field.stringValue = text
    field.isEditable = false
    field.isSelectable = false
    field.isBordered = false
    field.drawsBackground = false
    field.alignment = .center
    field.textColor = color
    field.font = bold ? .boldSystemFont(ofSize: size) : .systemFont(ofSize: size)
    return field
}

/// macOS 버전과 상관없이 같은 모양으로 보이는 단추.
final class FlatButton: NSButton {
    private let fill: NSColor
    private let textColor: NSColor

    init(_ title: String, size: CGFloat, fill: NSColor, textColor: NSColor, target: AnyObject, action: Selector) {
        self.fill = fill
        self.textColor = textColor
        super.init(frame: .zero)
        self.title = title
        self.target = target
        self.action = action
        font = .systemFont(ofSize: size, weight: .medium)
        isBordered = false
    }

    required init?(coder: NSCoder) { fatalError() }

    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }

    override func draw(_ dirtyRect: NSRect) {
        (isHighlighted ? fill.withAlphaComponent(fill.alphaComponent * 0.6) : fill).setFill()
        NSBezierPath(roundedRect: bounds, xRadius: 6, yRadius: 6).fill()
        let text = NSAttributedString(string: title, attributes: [.font: font!, .foregroundColor: textColor])
        let size = text.size()
        text.draw(at: NSPoint(x: (bounds.width - size.width) / 2, y: (bounds.height - size.height) / 2))
    }
}

final class LockView: NSView {
    private let model: Model
    private let password = NSSecureTextField()
    private let confirm = NSSecureTextField()
    private let message = label(size: 15, color: .orange)
    private let minutes = label(size: 56, bold: true)
    private let isSetup: Bool
    var firstField: NSView { password }

    init(model: Model, showsForm: Bool, notice: String?) {
        self.model = model
        isSetup = model.phase == .setup
        super.init(frame: .zero)
        guard showsForm else { return }
        if model.phase == .choosing { buildChooser() } else { buildForm(notice: notice) }
    }

    required init?(coder: NSCoder) { fatalError() }

    override func draw(_ dirtyRect: NSRect) {
        NSColor(red: 0.08, green: 0.11, blue: 0.16, alpha: 1).setFill()
        dirtyRect.fill()
    }

    func refresh() {
        message.stringValue = model.message.isEmpty ? " " : model.message
        minutes.stringValue = "\(Int(model.limit / 60))분"
    }

    /// 암호를 맞게 입력한 다음에만 나오는 시간 선택 화면. Return, Esc, 위·아래 화살표로도 쓸 수 있다.
    private func buildChooser() {
        let gray = NSColor(white: 0.72, alpha: 1), dark = NSColor(white: 0.3, alpha: 1)
        let less = FlatButton("−", size: 26, fill: dark, textColor: .white, target: self, action: #selector(decrease))
        let more = FlatButton("+", size: 26, fill: dark, textColor: .white, target: self, action: #selector(increase))
        let start = FlatButton("시작하기", size: 15, fill: .orange, textColor: .black, target: self, action: #selector(startSession))
        let cancel = FlatButton("취소", size: 14, fill: .clear, textColor: gray, target: self, action: #selector(cancelChoice))
        less.keyEquivalent = "\u{F701}"
        more.keyEquivalent = "\u{F700}"
        start.keyEquivalent = "\r"
        cancel.keyEquivalent = "\u{1b}"
        let picker = NSStackView(views: [less, minutes, more])
        picker.spacing = 10
        NSLayoutConstraint.activate([
            less.widthAnchor.constraint(equalToConstant: 56), less.heightAnchor.constraint(equalToConstant: 48),
            more.widthAnchor.constraint(equalToConstant: 56), more.heightAnchor.constraint(equalToConstant: 48),
            minutes.widthAnchor.constraint(equalToConstant: 188),
        ])
        place([label("⏳", size: 44), label("몇 분 동안 쓸까요?", size: 30, bold: true),
               label("5분씩 바꿀 수 있어요. (5분 ~ 180분)", size: 15, color: gray), picker, start, cancel],
              start: start, second: cancel, wide: [start, cancel])
    }

    @objc private func decrease() { model.adjustLimit(by: -limitStep); refresh() }
    @objc private func increase() { model.adjustLimit(by: limitStep); refresh() }
    @objc private func startSession() { model.start() }
    @objc private func cancelChoice() { model.lockNow() }

    private func buildForm(notice: String?) {
        let gray = NSColor(white: 0.72, alpha: 1)
        let title = isSetup ? "부모님 암호 만들기" : model.timeUp ? "시간이 다 됐어요" : "맥이 잠겨 있어요"
        let subtitle = isSetup ? "이 암호를 아는 사람만 사용 시간을 줄 수 있어요."
            : "부모님이 암호를 입력하면 쓸 수 있어요."
        let start = FlatButton(isSetup ? "암호 저장" : "확인", size: 15, fill: .orange, textColor: .black,
                               target: self, action: #selector(submit))
        let quit = FlatButton(isSetup ? "종료" : "암호 입력 후 앱 종료", size: 14, fill: .clear, textColor: gray,
                              target: self, action: #selector(quitApp))
        for (field, hint) in [(password, "암호"), (confirm, "암호 다시 입력")] {
            field.placeholderString = hint
            field.font = .systemFont(ofSize: 15)
            field.bezelStyle = .roundedBezel
            field.target = self
            field.cell?.sendsActionOnEndEditing = false  // Return을 눌렀을 때만 동작한다.
        }
        password.action = isSetup ? #selector(moveToConfirm) : #selector(submit)
        confirm.action = #selector(submit)

        var rows: [NSView] = [
            label(model.timeUp ? "⏰" : "🔒", size: 44), label(title, size: 30, bold: true),
            label(subtitle, size: 15, color: gray), password,
        ]
        if isSetup {
            rows.append(confirm)
            password.nextKeyView = confirm
            confirm.nextKeyView = password
        }
        rows += [message, start, quit]
        if let notice = notice { rows.append(label(notice, size: 13, color: gray)) }

        place(rows, start: start, second: quit, wide: [password, confirm, start, quit].filter(rows.contains))
    }

    private func place(_ rows: [NSView], start: NSView, second: NSView, wide: [NSView]) {
        let stack = NSStackView(views: rows)
        stack.orientation = .vertical
        stack.spacing = 14
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)
        var constraints = [
            stack.centerXAnchor.constraint(equalTo: centerXAnchor),
            stack.centerYAnchor.constraint(equalTo: centerYAnchor),
            start.heightAnchor.constraint(equalToConstant: 34),
            second.heightAnchor.constraint(equalToConstant: 28),
        ]
        for view in wide {
            constraints.append(view.widthAnchor.constraint(equalToConstant: 320))
        }
        NSLayoutConstraint.activate(constraints)
        refresh()
    }

    @objc private func moveToConfirm() { window?.makeFirstResponder(confirm) }

    @objc private func submit() {
        let (first, second) = (password.stringValue, confirm.stringValue)
        clear()
        if isSetup { model.setPassword(first, second) } else { model.unlock(first) }
    }

    @objc private func quitApp() {
        let entered = password.stringValue
        clear()
        model.quit(entered)
    }

    private func clear() {
        password.stringValue = ""
        confirm.stringValue = ""
        window?.makeFirstResponder(password)
    }
}

/// 화면 구석의 작고 투명한 시계. 마우스를 올리면 진해지고 잠그기 단추가 나온다.
final class TimerView: NSView {
    static let width: CGFloat = 190
    private static let compactHeight: CGFloat = 42
    private static let expandedHeight: CGFloat = 74

    private let model: Model
    private let used = label(size: 18)
    private let left = label(size: 18)
    private let warning = label("곧 잠겨요!", size: 12, bold: true)
    private var button: FlatButton!
    private var hovering = false
    private var urgent: Bool { model.remaining <= model.warningTime }
    /// 1분 남으면 처음 10초 동안은 마우스를 올리지 않아도 펼쳐 둔다.
    private var expanded: Bool { hovering || (urgent && model.remaining > model.warningTime - 10) }

    init(model: Model) {
        self.model = model
        super.init(frame: NSRect(x: 0, y: 0, width: Self.width, height: Self.compactHeight))
        button = FlatButton("지금 잠그기", size: 12, fill: NSColor(white: 1, alpha: 0.9), textColor: .black,
                            target: self, action: #selector(lock))
        let titles = [label("사용 시간", size: 10), label("남은 시간", size: 10)]
        for field in [used, left] { field.font = .monospacedDigitSystemFont(ofSize: 18, weight: .semibold) }
        for (index, pair) in zip(titles, [used, left]).enumerated() {
            let x = CGFloat(index) * Self.width / 2
            pair.0.frame = NSRect(x: x, y: 25, width: Self.width / 2, height: 14)
            pair.1.frame = NSRect(x: x, y: 2, width: Self.width / 2, height: 24)
        }
        button.frame = NSRect(x: Self.width - 88, y: -26, width: 80, height: 22)
        warning.frame = NSRect(x: 6, y: -24, width: 88, height: 17)
        for view in titles + [used, left, button!, warning] {
            view.autoresizingMask = .minYMargin  // 위쪽에 붙여 두고 아래로 펼친다.
            addSubview(view)
        }
        addTrackingArea(NSTrackingArea(rect: .zero, options: [.mouseEnteredAndExited, .activeAlways, .inVisibleRect],
                                       owner: self, userInfo: nil))
        refresh()
    }

    required init?(coder: NSCoder) { fatalError() }

    override var mouseDownCanMoveWindow: Bool { true }

    /// 단추가 아닌 곳은 어디를 잡아도 창을 옮길 수 있게 한다.
    override func hitTest(_ point: NSPoint) -> NSView? {
        let hit = super.hitTest(point)
        return hit === button || hit == nil ? hit : self
    }

    override func mouseEntered(with event: NSEvent) { setHovering(true) }
    override func mouseExited(with event: NSEvent) { setHovering(false) }

    func setHovering(_ value: Bool) {
        hovering = value
        refresh()
    }

    override func draw(_ dirtyRect: NSRect) {
        let base = urgent ? NSColor(red: 0.75, green: 0.05, blue: 0.05, alpha: 1) : NSColor.black
        base.withAlphaComponent(expanded ? 0.85 : urgent ? 0.65 : 0.5).setFill()
        NSBezierPath(roundedRect: bounds, xRadius: 10, yRadius: 10).fill()
    }

    func refresh() {
        // 두 숫자의 합이 항상 제한 시간과 같도록 한쪽에서 다른 쪽을 계산한다.
        let seconds = Int(model.used)
        used.stringValue = clock(seconds)
        left.stringValue = clock(Int(model.limit) - seconds)
        button.isHidden = !expanded
        warning.isHidden = !expanded || !urgent
        let height = expanded ? Self.expandedHeight : Self.compactHeight
        if frame.height != height {
            if let window = window {
                var target = window.frame
                target.origin.y += target.height - height
                target.size.height = height
                window.setFrame(target, display: true)
            } else {
                setFrameSize(NSSize(width: Self.width, height: height))
            }
        }
        needsDisplay = true
    }

    @objc private func lock() { model.lockNow() }
}

// MARK: - 창

/// 테두리 없는 창도 키보드 입력을 받을 수 있게 한다.
final class LockWindow: NSWindow {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { true }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    let model: Model
    private(set) var lockWindows: [NSWindow] = []
    private(set) var timerPanel: NSPanel?
    let alarm = Alarm()
    let loginItem: LoginItem
    private var timerTopRight: NSPoint?
    private var ticker: Timer?
    private var quitApproved = false
    private var isUpdatingWindows = false
    var setPresentation: (NSApplication.PresentationOptions) -> Void = { options in
        #if !TEST
        NSApp.presentationOptions = options
        #endif
    }

    init(model: Model, loginItem: LoginItem = LoginItem()) {
        self.model = model
        self.loginItem = loginItem
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        model.onPhaseChange = { [weak self] in
            self?.alarm.stop()
            self?.enableLoginItem()
            self?.updateWindows()
        }
        model.onMessage = { [weak self] in
            self?.lockWindows.forEach { ($0.contentView as? LockView)?.refresh() }
        }
        // 1분 전: 3번. 종료: 약 15초 동안, 암호를 맞게 입력하면 바로 멈춘다.
        model.onWarning = { [weak self] in self?.alarm.ring("Glass", times: 3, every: 1) }
        model.onTimeUp = { [weak self] in self?.alarm.ring("Ping", times: 20, every: 0.75) }
        model.onQuit = { [weak self] in
            self?.quitApproved = true
            NSApp.terminate(nil)
        }
        NotificationCenter.default.addObserver(
            self, selector: #selector(updateWindows),
            name: NSApplication.didChangeScreenParametersNotification, object: nil)

        let ticker = Timer(timeInterval: 0.25, target: self, selector: #selector(tick), userInfo: nil, repeats: true)
        RunLoop.main.add(ticker, forMode: .common)
        self.ticker = ticker
        enableLoginItem()
        updateWindows()
    }

    /// 암호를 정한 뒤부터, 로그인하면 자동으로 시작되게 한다.
    private func enableLoginItem() {
        guard model.phase != .setup, loginItem.isInstalled else { return }
        do { try loginItem.enable() } catch {
            NSLog("자동 시작을 설정하지 못했습니다: %@", error.localizedDescription)
        }
    }

    /// 암호 없이 종료할 수 없다. 단, 로그아웃·재시동·시스템 종료는 막지 않는다.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        let reason = NSAppleEventManager.shared().currentAppleEvent?
            .attributeDescriptor(forKeyword: AEKeyword(kAEQuitReason))
        return quitApproved || reason != nil ? .terminateNow : .terminateCancel
    }

    @objc private func tick() {
        model.tick()
        (timerPanel?.contentView as? TimerView)?.refresh()
        #if !TEST
        if model.phase != .running, !NSApp.isActive { focusLock() }
        #endif
    }

    @objc private func updateWindows() {
        // 화면 모드를 바꾸면 그 도중에 화면 변경 알림이 와서 이 함수가 다시 불린다.
        // 겹쳐 실행되어 창이 남지 않도록 막고, 창은 모드를 바꾼 다음에 만든다.
        guard !isUpdatingWindows else { return }
        isUpdatingWindows = true
        defer { isUpdatingWindows = false }
        setPresentation(model.phase == .running ? [] : [
            .hideDock, .hideMenuBar, .disableProcessSwitching, .disableForceQuit,
            .disableHideApplication, .disableAppleMenu,
        ])
        lockWindows.forEach { $0.orderOut(nil) }
        lockWindows = []
        if let panel = timerPanel {
            timerTopRight = NSPoint(x: panel.frame.maxX, y: panel.frame.maxY)  // 옮겨 둔 자리를 기억한다.
            panel.orderOut(nil)
        }
        timerPanel = nil
        if model.phase == .running { showTimer() } else { showLock() }
    }

    private func showLock() {
        #if TEST
        let frames = [NSRect(x: 0, y: 0, width: 900, height: 600)]
        #else
        let frames = NSScreen.screens.map { $0.frame }
        #endif
        // screens[0]은 메뉴 막대가 있는 주 화면. 입력창은 여기에만 둔다.
        for (index, frame) in frames.enumerated() {
            let window = LockWindow(contentRect: frame, styleMask: .borderless, backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.appearance = NSAppearance(named: .aqua)
            let notice = loginItem.isInstalled ? nil : "자동 시작은 앱을 응용 프로그램 폴더로 옮겨 실행해야 켜져요."
            let view = LockView(model: model, showsForm: index == 0, notice: notice)
            window.contentView = view
            window.initialFirstResponder = index == 0 && model.phase != .choosing ? view.firstField : nil
            window.setFrame(frame, display: true)
            #if !TEST
            window.level = .screenSaver
            window.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary, .ignoresCycle]
            #else
            window.alphaValue = 0  // 테스트에서는 보이지 않게 띄운다.
            #endif
            window.orderFrontRegardless()
            lockWindows.append(window)
        }
        #if !TEST
        focusLock()
        #endif
    }

    private func focusLock() {
        NSApp.activate(ignoringOtherApps: true)
        lockWindows.first?.makeKeyAndOrderFront(nil)
    }

    private func showTimer() {
        let panel = NSPanel(contentRect: .zero, styleMask: [.borderless, .nonactivatingPanel],
                            backing: .buffered, defer: false)
        let view = TimerView(model: model)
        let size = view.frame.size
        panel.contentView = view
        panel.setContentSize(size)
        panel.isReleasedWhenClosed = false
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hidesOnDeactivate = false
        panel.isMovableByWindowBackground = true
        panel.level = .statusBar
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary]
        // 옮겨 둔 자리가 있으면 거기에, 없으면 오른쪽 위 구석에 둔다.
        let area = NSScreen.screens.first?.visibleFrame ?? .zero
        var corner = NSPoint(x: area.maxX - 8, y: area.maxY - 8)
        if let saved = timerTopRight,
           NSScreen.screens.contains(where: {
               $0.frame.contains(NSRect(x: saved.x - size.width, y: saved.y - size.height, width: size.width, height: size.height))
           }) { corner = saved }
        panel.setFrameOrigin(NSPoint(x: corner.x - size.width, y: corner.y - size.height))
        #if TEST
        panel.alphaValue = 0
        #endif
        panel.orderFrontRegardless()
        timerPanel = panel
    }
}

// MARK: - 시작

// 빌드 확인용: 화면을 잠그지 않고 앱이 실행되는지만 알려 준다.
if CommandLine.arguments.contains("--check") {
    print("OK")
    exit(0)
}

#if !TEST
// 이미 켜져 있으면 두 번째로 켜진 쪽은 바로 끝낸다.
let others = NSRunningApplication.runningApplications(withBundleIdentifier: LoginItem.label)
    .filter { $0.processIdentifier != getpid() && !$0.isTerminated }
if !others.isEmpty { exit(0) }
#endif

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
#if TEST
let testDir = URL(fileURLWithPath: CommandLine.arguments[1])
let delegate = AppDelegate(
    model: Model(store: PasswordStore(file: testDir.appendingPathComponent("password"))),
    loginItem: LoginItem(bundlePath: "/Applications/맥타이머.app", home: testDir.path))
startTests(delegate, output: testDir)
#else
let delegate = AppDelegate(model: Model(store: .standard))
#endif
app.delegate = delegate
app.run()
