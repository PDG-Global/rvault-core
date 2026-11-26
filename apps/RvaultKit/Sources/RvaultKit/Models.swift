// SPDX-License-Identifier: AGPL-3.0-only
public struct ItemSummary: Codable, Identifiable, Sendable {
    public let id: String
    public let item_type: String
    public let version: Int
    public let title: String
    public let username: String
    public let url: String?          // absent-when-nil in JSON → decodes to nil
    public let has_totp: Bool
}
public struct ItemDetail: Codable, Sendable {
    public let id: String
    public let item_type: String
    public let version: Int
    public let title: String
    public let username: String
    public let password: String      // secret
    public let url: String?
    public let notes: String?        // always present (nullable)
    public let totp: String?         // otpauth:// URI (secret), always present (nullable)
    public let has_totp: Bool
}
public struct NewLogin: Codable, Sendable {   // matches AddLoginReq: {title,username,password,url?,notes?,totp?}
    public var title: String
    public var username: String
    public var password: String
    public var url: String?
    public var notes: String?
    public var totp: String?

    public init(title: String, username: String, password: String, url: String? = nil, notes: String? = nil, totp: String? = nil) {
        self.title = title
        self.username = username
        self.password = password
        self.url = url
        self.notes = notes
        self.totp = totp
    }
}
public struct TotpState: Codable, Sendable {  // {"present":false} | {"present":true,"code","seconds_remaining"}
    public let present: Bool
    public let code: String?               // secret
    public let seconds_remaining: Int?
}
