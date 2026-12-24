import XCTest
@testable import SxCore

final class ApprovalDurationTests: XCTestCase {
    func testDefaultIsADayAndOffered() {
        XCTAssertEqual(ApprovalDuration.hours(stored: nil), 24)
        XCTAssertEqual(ApprovalDuration.options(preferred: 24), [8, 12, 24])
    }

    func testStoredValueNeverExceedsADay() {
        XCTAssertEqual(ApprovalDuration.hours(stored: 12), 12)
        XCTAssertEqual(ApprovalDuration.hours(stored: 1000), 24)
        XCTAssertEqual(ApprovalDuration.hours(stored: -3), 0)
    }

    func testAskEveryTimeOffersNothingAndShortSettingStays() {
        XCTAssertEqual(ApprovalDuration.options(preferred: 0), [])
        XCTAssertEqual(ApprovalDuration.options(preferred: 1), [1, 8, 12, 24])
    }

    func testTerminalAcceptsEveryChoice() {
        for h in ApprovalDuration.choices {
            XCTAssertEqual(TerminalApproval.duration("\(h)h"), TimeInterval(h) * 3600)
        }
        XCTAssertNil(TerminalApproval.duration("25h"))
    }
}
