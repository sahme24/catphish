import CoreML
import Foundation
import Vision

/// Reads the words in a picture on this phone. The picture goes nowhere.
enum PictureReader {
    static func words(in picture: Data) async throws -> String {
        try await Task.detached(priority: .userInitiated) {
            let request = VNRecognizeTextRequest()
            request.recognitionLevel = .accurate
            // Guessing at spelling would also "correct" a fake web address.
            request.usesLanguageCorrection = false
            request.automaticallyDetectsLanguage = true
            #if targetEnvironment(simulator)
            // The simulator has no neural engine to read with.
            for (stage, devices) in try request.supportedComputeStageDevices {
                let processor = devices.first { if case .cpu = $0 { true } else { false } }
                request.setComputeDevice(processor, for: stage)
            }
            #endif
            try VNImageRequestHandler(data: picture).perform([request])
            return Words.tidy((request.results ?? []).compactMap { seen in
                seen.topCandidates(1).first.map { ($0.string, 1 - seen.boundingBox.maxY) }
            })
        }.value
    }
}
