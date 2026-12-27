import AppKit
import CoreImage
import CoreImage.CIFilterBuiltins

enum QRCodeGenerator {
    /// Generates a razor-sharp nearest-neighbor QR code NSImage from a UTF-8 string.
    static func makeImage(from payload: String, size: CGFloat = 360) -> NSImage? {
        guard let data = payload.data(using: .utf8) else { return nil }
        let filter = CIFilter.qrCodeGenerator()
        filter.setValue(data, forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")

        guard let outputImage = filter.outputImage else { return nil }
        let extent = outputImage.extent
        guard extent.width > 0, extent.height > 0 else { return nil }

        let scaleX = size / extent.width
        let scaleY = size / extent.height
        let transformed = outputImage.transformed(by: CGAffineTransform(scaleX: scaleX, y: scaleY))

        let context = CIContext(options: [.useSoftwareRenderer: false])
        guard let cgImage = context.createCGImage(transformed, from: transformed.extent) else {
            return nil
        }

        let image = NSImage(size: NSSize(width: size, height: size))
        image.addRepresentation(NSBitmapImageRep(cgImage: cgImage))
        image.isTemplate = false
        return image
    }
}
