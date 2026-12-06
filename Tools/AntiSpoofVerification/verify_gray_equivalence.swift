// SPDX-License-Identifier: GPL-3.0-only
//
//  verify_gray_equivalence.swift
//  RecognizeMe
//
//  Guards the Rec.601 grayscale conversion in `AntiSpoofCropExtractor`: the Accelerate path and the
//  scalar fallback must produce identical bytes for the same RGBA input, and the CGContext that
//  fills the buffer must really have `bytesPerRow == side * 4` (the fallback indexes the buffer as a
//  flat stream, which is only valid without row padding).
//

import Accelerate
import CoreGraphics
import Foundation

@main
struct GrayEquivalence {
    static func main() {
        var failed = 0
        var passed = 0

        func check(_ name: String, _ condition: Bool, _ detail: String = "") {
            if condition {
                passed += 1
                print("  [PASS] \(name)\(detail.isEmpty ? "" : " — \(detail)")")
            } else {
                failed += 1
                print("  [FAIL] \(name)\(detail.isEmpty ? "" : " — \(detail)")")
            }
        }

        print("== Rec.601 grayscale equivalence (accelerate vs scalar fallback) ==")

        for side in [64, 384] {
            let bytesPerRow = side * 4
            var rgbx = [UInt8](repeating: 0, count: side * bytesPerRow)
            var seed: UInt64 = 0x9E37_79B9_7F4A_7C15
            for index in rgbx.indices {
                seed = seed &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
                rgbx[index] = UInt8(truncatingIfNeeded: seed >> 33)
            }

            let pixelCount = side * side
            var accelerated = [UInt8](repeating: 0, count: pixelCount)
            var rec601Matrix: [Int16] = [9798, 19235, 3735, 0]

            let error: vImage_Error = rgbx.withUnsafeMutableBytes { srcBuf in
                accelerated.withUnsafeMutableBytes { dstBuf in
                    guard let srcPtr = srcBuf.baseAddress, let dstPtr = dstBuf.baseAddress else {
                        return kvImageNullPointerArgument
                    }
                    var srcVImage = vImage_Buffer(
                        data: srcPtr,
                        height: vImagePixelCount(side),
                        width: vImagePixelCount(side),
                        rowBytes: bytesPerRow
                    )
                    var dstVImage = vImage_Buffer(
                        data: dstPtr,
                        height: vImagePixelCount(side),
                        width: vImagePixelCount(side),
                        rowBytes: side
                    )
                    return vImageMatrixMultiply_ARGB8888ToPlanar8(
                        &srcVImage,
                        &dstVImage,
                        &rec601Matrix,
                        32768,
                        nil,
                        16384,
                        vImage_Flags(kvImageNoFlags)
                    )
                }
            }
            check("side \(side): Accelerate conversion succeeds", error == kvImageNoError, "err=\(error)")

            var fallback = [UInt8](repeating: 0, count: pixelCount)
            var srcIdx = 0
            for i in 0..<pixelCount {
                let r = Int(rgbx[srcIdx])
                let g = Int(rgbx[srcIdx + 1])
                let b = Int(rgbx[srcIdx + 2])
                fallback[i] = UInt8((9798 * r + 19235 * g + 3735 * b + 16384) >> 15)
                srcIdx += 4
            }

            let mismatches = zip(accelerated, fallback).reduce(into: 0) { count, pair in
                if pair.0 != pair.1 { count += 1 }
            }
            check(
                "side \(side): scalar fallback is bit-identical to Accelerate",
                mismatches == 0,
                "mismatchedPixels=\(mismatches)/\(pixelCount)"
            )
        }

        // The fallback walks the buffer as a flat stream, so the drawing context must not pad rows.
        for side in [64, 384] {
            let bytesPerRow = side * 4
            let bitmapInfo = CGImageAlphaInfo.noneSkipLast.rawValue | CGBitmapInfo.byteOrder32Big.rawValue
            let space = CGColorSpace(name: CGColorSpace.sRGB) ?? CGColorSpaceCreateDeviceRGB()
            var buffer = [UInt8](repeating: 0, count: side * bytesPerRow)
            let rowBytesOK: Bool = buffer.withUnsafeMutableBytes { rawBuf in
                guard let ptr = rawBuf.baseAddress,
                      let ctx = CGContext(
                          data: ptr,
                          width: side,
                          height: side,
                          bitsPerComponent: 8,
                          bytesPerRow: bytesPerRow,
                          space: space,
                          bitmapInfo: bitmapInfo
                      ) else {
                    return false
                }
                return ctx.bytesPerRow == bytesPerRow
            }
            check("side \(side): drawing context keeps bytesPerRow == side * 4", rowBytesOK)
        }

        print("\n=== Summary: \(passed) passed, \(failed) failed ===")
        if failed == 0 {
            print("ALL GRAYSCALE EQUIVALENCE CHECKS PASSED.")
        }
        exit(failed == 0 ? 0 : 1)
    }
}
