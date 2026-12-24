/// How long "Allow for …" on the approval card remembers a request.
public enum ApprovalDuration {
    /// Offered in the card's dropdown, in hours.
    public static let choices = [8, 12, 24]
    public static let defaultHours = 24
    public static let maxHours = Int(TerminalApproval.maxGrant / 3600)

    /// The saved setting as usable hours: nil (never set) is the default, 0 asks every time,
    /// nothing exceeds 24 h (any process of the user can rewrite UserDefaults).
    public static func hours(stored: Int?) -> Int {
        guard let stored else { return defaultHours }
        return min(max(stored, 0), maxHours)
    }

    /// Dropdown entries when the setting is `preferred` hours; empty when it asks every time.
    /// A shorter setting (e.g. 1 h) stays selectable.
    public static func options(preferred: Int) -> [Int] {
        let p = hours(stored: preferred)
        guard p > 0 else { return [] }
        return Set(choices + [p]).sorted()
    }
}
