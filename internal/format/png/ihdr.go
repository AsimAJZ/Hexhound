package png

import (
	"encoding/binary"
	"fmt"
	"math"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

const (
	ihdrDataLen     = 13
	maxPNGDimension = 2147483647 // 2^31 - 1 per PNG specification
)

// IHDR holds the parsed fields of a PNG IHDR chunk.
type IHDR struct {
	Width       uint32
	Height      uint32
	BitDepth    uint8
	ColorType   uint8
	Compression uint8
	Filter      uint8
	Interlace   uint8
}

func validBitDepth(colorType, bitDepth uint8) bool {
	switch colorType {
	case 0:
		return bitDepth == 1 || bitDepth == 2 ||
			bitDepth == 4 || bitDepth == 8 || bitDepth == 16
	case 2:
		return bitDepth == 8 || bitDepth == 16
	case 3:
		return bitDepth == 1 || bitDepth == 2 ||
			bitDepth == 4 || bitDepth == 8
	case 4, 6:
		return bitDepth == 8 || bitDepth == 16
	default:
		return false
	}
}

func validColorType(colorType uint8) bool {
	switch colorType {
	case 0, 2, 3, 4, 6:
		return true
	default:
		return false
	}
}

func channelsForColorType(colorType uint8) (int, bool) {
	switch colorType {
	case 0, 3:
		return 1, true
	case 2:
		return 3, true
	case 4:
		return 2, true
	case 6:
		return 4, true
	default:
		return 0, false
	}
}

func checkDimensions(dim uint32) bool {
	return dim >= 1 && dim <= maxPNGDimension
}

// parseAndValidateIHDR decodes a 13-byte IHDR payload and checks PNG
// specification prerequisites. Returns ok=true only when all prerequisites
// needed for safe downstream chunk and image-data validation pass.
func parseAndValidateIHDR(data []byte) (IHDR, []scan.Finding, bool) {
	var hdr IHDR
	if len(data) != ihdrDataLen {
		return hdr, []scan.Finding{specFinding(
			CodeIHDRLengthInvalid,
			fmt.Sprintf("IHDR payload length is %d bytes; the PNG specification requires exactly %d bytes.", len(data), ihdrDataLen),
		)}, false
	}

	hdr = IHDR{
		Width:       binary.BigEndian.Uint32(data[0:4]),
		Height:      binary.BigEndian.Uint32(data[4:8]),
		BitDepth:    data[8],
		ColorType:   data[9],
		Compression: data[10],
		Filter:      data[11],
		Interlace:   data[12],
	}

	var findings []scan.Finding

	if !checkDimensions(hdr.Width) {
		findings = append(findings, specFinding(
			CodeIHDRInvalidWidth,
			fmt.Sprintf("IHDR width is %d; the PNG specification requires width in 1..%d.", hdr.Width, maxPNGDimension),
		))
	}
	if !checkDimensions(hdr.Height) {
		findings = append(findings, specFinding(
			CodeIHDRInvalidHeight,
			fmt.Sprintf("IHDR height is %d; the PNG specification requires height in 1..%d.", hdr.Height, maxPNGDimension),
		))
	}
	if !validColorType(hdr.ColorType) {
		findings = append(findings, specFinding(
			CodeIHDRInvalidColorType,
			fmt.Sprintf("IHDR color type is %d; the PNG specification allows only 0, 2, 3, 4, or 6.", hdr.ColorType),
		))
	} else if !validBitDepth(hdr.ColorType, hdr.BitDepth) {
		findings = append(findings, specFinding(
			CodeIHDRInvalidBitDepth,
			fmt.Sprintf("IHDR bit depth %d is invalid for color type %d under the PNG specification.", hdr.BitDepth, hdr.ColorType),
		))
	}
	if hdr.Compression != 0 {
		findings = append(findings, specFinding(
			CodeIHDRInvalidCompression,
			fmt.Sprintf("IHDR compression method is %d; the PNG specification allows only 0.", hdr.Compression),
		))
	}
	if hdr.Filter != 0 {
		findings = append(findings, specFinding(
			CodeIHDRInvalidFilter,
			fmt.Sprintf("IHDR filter method is %d; the PNG specification allows only 0.", hdr.Filter),
		))
	}
	if hdr.Interlace != 0 && hdr.Interlace != 1 {
		findings = append(findings, specFinding(
			CodeIHDRInvalidInterlace,
			fmt.Sprintf("IHDR interlace method is %d; the PNG specification allows only 0 (none) or 1 (Adam7).", hdr.Interlace),
		))
	}

	if len(findings) > 0 {
		return hdr, findings, false
	}

	channels, _ := channelsForColorType(hdr.ColorType)
	bpp := uint64(channels) * uint64(hdr.BitDepth)
	rowBytes := (uint64(hdr.Width)*bpp + 7) / 8
	if rowBytes > uint64(math.MaxInt64-1) {
		findings = append(findings, specFinding(
			CodeIHDRDimensionOverflow,
			fmt.Sprintf("IHDR width %d with %d bits per pixel overflows scanline size math.", hdr.Width, bpp),
		))
		return hdr, findings, false
	}

	return hdr, nil, true
}
