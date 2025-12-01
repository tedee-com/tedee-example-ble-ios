//
//  Configuration.swift
//  tedee example
//
//  Created by Mateusz Samosij on 28/02/2024.
//

import Foundation

enum Configuration {
    static let SerialNumber = "10530206-030484"
    static let Certificate = "AQECAgECAwRpOfVSBAF/BQQAAAAABgQAAVF/BwRpK4kACARrDLyACQQAAKmCCgQABCwqCwgAAAGaobJvw35BBLWAiNXPABNL1/1xL2ipsWmMQqoIPlt3PQUso324HEF7g1dUN71cYcCvW0DJu+luXOeYwT1PqvG6s1TdP5WyjuR/RzBFAiEA0K5iL+PS752ElqVSAhU6d3EB9KGqHqtZ0lhle3wisSgCIC9DdqTQ8AYSXTgMHrvYr85r73r4L7SQx693HVGOQbN8"
    static let Expiration = "2025-12-10T22:33:54.2024536Z"
    static let DevicePublicKey = "BLhyajeIiKYRYEjnzELUAaZvAxcGXFmuXjwDm/2pmrbYNesFUTmitZloREirQdXZQ4ToaCAHPtg+f7ULfGgfjBw="
    static let MobilePublicKey = "BLWAiNXPABNL1/1xL2ipsWmMQqoIPlt3PQUso324HEF7g1dUN71cYcCvW0DJu+luXOeYwT1PqvG6s1TdP5WyjuQ="
}

extension Configuration {
    static var expirationDate: Date = {
        guard let expirationDate = Date.date(from: Expiration,
                                             format: "yyyy-MM-dd'T'HH:mm:ss.SSSSSSS'Z'", isUTC: true) else {
            fatalError("Invalid expiration date format")
        }
        
        return expirationDate
    }()
}

extension Date {
    static var dF = DateFormatter()
    
    static func date(from string: String, format: String = "yyyy-MM-dd'T'HH:mm:ss", isUTC: Bool = false, locale: Locale? = nil) -> Date? {
        dF.dateFormat = format
        dF.locale = locale ?? Locale(identifier: "en_US_POSIX")
        dF.timeZone = isUTC ? TimeZone(abbreviation: "UTC") : Calendar.current.timeZone
        return dF.date(from: string)
    }
}
