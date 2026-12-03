package jpeg

import (
	"encoding/binary"
	"fmt"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

// JPEG marker second-byte values (following 0xFF).
const (
	markerSOI  byte = 0xD8
	markerEOI  byte = 0xD9
	markerSOS  byte = 0xDA
	markerDQT  byte = 0xDB
	markerDNL  byte = 0xDC
	markerDRI  byte = 0xDD
	markerDHT  byte = 0xC4
	markerDAC  byte = 0xCC
	markerCOM  byte = 0xFE
	markerAPP0 byte = 0xE0
	markerAPPF byte = 0xEF
	markerRST0 byte = 0xD0
	markerRST7 byte = 0xD7
	markerTEM  byte = 0x01

	markerSOF0  byte = 0xC0 // Baseline DCT
	markerSOF2  byte = 0xC2 // Progressive DCT
	markerSOF3  byte = 0xC3 // Lossless (Huffman)
	markerSOF7  byte = 0xC7 // Differential lossless (Huffman)
	markerSOF11 byte = 0xCB // Lossless (Arithmetic)
	markerSOF15 byte = 0xCF // Differential lossless (Arithmetic)
)

const (
	CodeSOFInvalidLength     = "jpeg.sof_invalid_length"
	CodeSOFInvalidDimensions = "jpeg.sof_invalid_dimensions"
	CodeSOFInvalidPrecision  = "jpeg.sof_invalid_precision"
	CodeSOFInvalidComponents = "jpeg.sof_invalid_components"
	CodeSOFDuplicate         = "jpeg.sof_duplicate"
	CodeDRIInvalidLength     = "jpeg.dri_invalid_length"
	CodeDNLInvalid           = "jpeg.dnl_invalid"
	CodeSOSBeforeSOF         = "jpeg.sos_before_sof"
	CodeSOSInvalid           = "jpeg.sos_invalid"
	CodePolicyPixelCount     = "jpeg.policy_pixel_count"
)

// Frame holds the validated geometry and component map from a JPEG SOF segment.
type Frame struct {
	Marker        byte
	Precision     uint8
	Height        uint16
	Width         uint16
	NumComponents uint8
	ComponentIDs  map[uint8]struct{}
}

// sofOutcome captures parsed frame data, findings, and whether scanning can continue.
type sofOutcome struct {
	frame      Frame
	findings   []scan.Finding
	usable     bool
	policyTrip bool
}

// isSOFMarker reports whether marker is one of the JPEG Start of Frame markers
// (0xC0..0xCF excluding 0xC4 DHT, 0xC8 JPG extension, and 0xCC DAC).
func isSOFMarker(marker byte) bool {
	if marker < 0xC0 || marker > 0xCF {
		return false
	}
	return marker != markerDHT && marker != 0xC8 && marker != markerDAC
}

func isLosslessSOF(marker byte) bool {
	switch marker {
	case markerSOF3, markerSOF7, markerSOF11, markerSOF15:
		return true
	default:
		return false
	}
}

// parseSOF validates a Start of Frame payload (excluding the 2-byte marker and 2-byte length).
func parseSOF(marker byte, data []byte) sofOutcome {
	var out sofOutcome
	if len(data) < 6 {
		out.findings = append(out.findings, specFinding(
			CodeSOFInvalidLength,
			fmt.Sprintf("SOF (0xFF%02X) payload is %d bytes; minimum valid SOF payload is 6 bytes.", marker, len(data)),
		))
		return out
	}

	precision := data[0]
	height := binary.BigEndian.Uint16(data[1:3])
	width := binary.BigEndian.Uint16(data[3:5])
	numComp := data[5]

	expectedLen := 6 + 3*int(numComp)
	if len(data) != expectedLen {
		out.findings = append(out.findings, specFinding(
			CodeSOFInvalidLength,
			fmt.Sprintf("SOF (0xFF%02X) payload length is %d bytes, expected %d bytes for %d component(s).", marker, len(data), expectedLen, numComp),
		))
		return out
	}

	frame := Frame{
		Marker:        marker,
		Precision:     precision,
		Height:        height,
		Width:         width,
		NumComponents: numComp,
		ComponentIDs:  make(map[uint8]struct{}, numComp),
	}

	usable := true

	// Validate sample precision against SOF type.
	if !isValidPrecision(marker, precision) {
		out.findings = append(out.findings, specFinding(
			CodeSOFInvalidPrecision,
			fmt.Sprintf("SOF (0xFF%02X) declares invalid sample precision %d bits.", marker, precision),
		))
		usable = false
	}

	// Width must be >= 1. Height == 0 is deferred to DNL verification in stream.go.
	if width == 0 {
		out.findings = append(out.findings, specFinding(
			CodeSOFInvalidDimensions,
			"SOF declares image width 0; the JPEG specification requires width in 1..65535.",
		))
		usable = false
	}

	// Validate component count (progressive DCT restricts Nf to 1..4).
	if numComp == 0 {
		out.findings = append(out.findings, specFinding(
			CodeSOFInvalidComponents,
			"SOF declares 0 image components; the JPEG specification requires at least 1 component.",
		))
		usable = false
	} else if (marker == markerSOF2 || marker == 0xCA) && numComp > 4 {
		out.findings = append(out.findings, specFinding(
			CodeSOFInvalidComponents,
			fmt.Sprintf("Progressive SOF (0xFF%02X) declares %d components; progressive JPEG allows 1..4 components.", marker, numComp),
		))
		usable = false
	}

	// Validate each 3-byte component specification (Ci, Hi/Vi, Tqi).
	lossless := isLosslessSOF(marker)
	var compErr string
	for i := 0; i < int(numComp); i++ {
		base := 6 + 3*i
		compID := data[base]
		hv := data[base+1]
		h := hv >> 4
		v := hv & 0x0F
		tq := data[base+2]

		if _, dup := frame.ComponentIDs[compID]; dup {
			if compErr == "" {
				compErr = fmt.Sprintf("duplicate component ID %d", compID)
			}
		}
		frame.ComponentIDs[compID] = struct{}{}

		if h < 1 || h > 4 || v < 1 || v > 4 {
			if compErr == "" {
				compErr = fmt.Sprintf("component %d has invalid sampling factors H=%d, V=%d (must be 1..4)", compID, h, v)
			}
		}

		if lossless {
			if tq != 0 && compErr == "" {
				compErr = fmt.Sprintf("lossless component %d has non-zero quantization selector %d", compID, tq)
			}
		} else if tq > 3 && compErr == "" {
			compErr = fmt.Sprintf("component %d has quantization table selector %d (must be 0..3)", compID, tq)
		}
	}

	if compErr != "" {
		out.findings = append(out.findings, specFinding(
			CodeSOFInvalidComponents,
			fmt.Sprintf("SOF (0xFF%02X) has invalid component specification: %s.", marker, compErr),
		))
		usable = false
	}

	// Static pixel-bomb cap (checked whenever both dimensions are known).
	if width > 0 && height > 0 {
		pixels := uint64(width) * uint64(height)
		if pixels > MaxPixelCount {
			out.findings = append(out.findings, policyFinding(
				CodePolicyPixelCount,
				fmt.Sprintf("Declared JPEG dimensions %dx%d (%d pixels) exceed HexHound's %d-pixel limit.", width, height, pixels, MaxPixelCount),
			))
			out.policyTrip = true
		}
	}

	out.frame = frame
	out.usable = usable
	return out
}

func isValidPrecision(marker, precision byte) bool {
	if isLosslessSOF(marker) {
		return precision >= 2 && precision <= 16
	}
	if marker == markerSOF0 {
		return precision == 8
	}
	return precision == 8 || precision == 12
}

// validateDRI checks a Define Restart Interval (0xFFDD) payload.
func validateDRI(data []byte) []scan.Finding {
	if len(data) != 2 {
		return []scan.Finding{specFinding(
			CodeDRIInvalidLength,
			fmt.Sprintf("DRI (0xFFDD) payload length is %d bytes; the JPEG specification requires exactly 2 bytes.", len(data)),
		)}
	}
	return nil
}

// validateDNL checks a Define Number of Lines (0xFFDC) payload and returns the declared height.
func validateDNL(data []byte) (uint16, []scan.Finding) {
	if len(data) != 2 {
		return 0, []scan.Finding{specFinding(
			CodeDNLInvalid,
			fmt.Sprintf("DNL (0xFFDC) payload length is %d bytes; the JPEG specification requires exactly 2 bytes.", len(data)),
		)}
	}
	lines := binary.BigEndian.Uint16(data[0:2])
	if lines == 0 {
		return 0, []scan.Finding{specFinding(
			CodeDNLInvalid,
			"DNL (0xFFDC) declares 0 lines; the JPEG specification requires height in 1..65535.",
		)}
	}
	return lines, nil
}

// validateSOS validates a Start of Scan (0xFFDA) header payload against the active SOF frame.
func validateSOS(data []byte, hasSOF bool, frame Frame) []scan.Finding {
	var findings []scan.Finding

	if !hasSOF {
		findings = append(findings, specFinding(
			CodeSOSBeforeSOF,
			"Encountered SOS (0xFFDA) before any valid Start of Frame (SOF) marker.",
		))
		return findings
	}

	if len(data) < 6 {
		findings = append(findings, specFinding(
			CodeSOSInvalid,
			fmt.Sprintf("SOS payload is %d bytes; minimum valid SOS payload is 6 bytes.", len(data)),
		))
		return findings
	}

	ns := data[0]
	if ns < 1 || ns > 4 || ns > frame.NumComponents {
		findings = append(findings, specFinding(
			CodeSOSInvalid,
			fmt.Sprintf("SOS declares %d scan component(s); must be in 1..4 and not exceed SOF component count (%d).", ns, frame.NumComponents),
		))
		return findings
	}

	expectedLen := 1 + 2*int(ns) + 3
	if len(data) != expectedLen {
		findings = append(findings, specFinding(
			CodeSOSInvalid,
			fmt.Sprintf("SOS payload length is %d bytes, expected %d bytes for %d scan component(s).", len(data), expectedLen, ns),
		))
		return findings
	}

	maxTableIdx := byte(3)
	if frame.Marker == markerSOF0 {
		maxTableIdx = 1
	}

	seenComp := make(map[uint8]struct{}, ns)
	for i := 0; i < int(ns); i++ {
		base := 1 + 2*i
		cs := data[base]
		tdta := data[base+1]
		td := tdta >> 4
		ta := tdta & 0x0F

		if _, exists := frame.ComponentIDs[cs]; !exists {
			findings = append(findings, specFinding(
				CodeSOSInvalid,
				fmt.Sprintf("SOS references unknown component selector %d not declared in SOF.", cs),
			))
			return findings
		}
		if _, dup := seenComp[cs]; dup {
			findings = append(findings, specFinding(
				CodeSOSInvalid,
				fmt.Sprintf("SOS references duplicate component selector %d within the same scan.", cs),
			))
			return findings
		}
		seenComp[cs] = struct{}{}

		if td > maxTableIdx || ta > maxTableIdx {
			findings = append(findings, specFinding(
				CodeSOSInvalid,
				fmt.Sprintf("SOS component %d uses out-of-range Huffman table selectors (DC=%d, AC=%d; max allowed %d).", cs, td, ta, maxTableIdx),
			))
			return findings
		}
	}

	// Validate spectral selection (Ss, Se) and successive approximation (Ah, Al).
	specBase := 1 + 2*int(ns)
	ss := data[specBase]
	se := data[specBase+1]
	ahal := data[specBase+2]
	ah := ahal >> 4
	al := ahal & 0x0F

	if !isLosslessSOF(frame.Marker) {
		if ss > 63 || se > 63 || ss > se {
			findings = append(findings, specFinding(
				CodeSOSInvalid,
				fmt.Sprintf("SOS declares invalid DCT spectral selection range Ss=%d, Se=%d (must satisfy 0 <= Ss <= Se <= 63).", ss, se),
			))
			return findings
		}
		if ah > 13 || al > 13 {
			findings = append(findings, specFinding(
				CodeSOSInvalid,
				fmt.Sprintf("SOS declares invalid successive approximation bit positions Ah=%d, Al=%d (must be 0..13).", ah, al),
			))
			return findings
		}
	}

	return findings
}

func specFinding(code, detail string) scan.Finding {
	return scan.Finding{
		Kind:        scan.FindingKindIndicator,
		Code:        code,
		Rule:        scan.RuleFormatSpec,
		Explanation: detail + " This is a JPEG file-format specification violation, not proof that the file is malicious or merely corrupted.",
	}
}

func policyFinding(code, detail string) scan.Finding {
	return scan.Finding{
		Kind:        scan.FindingKindIndicator,
		Code:        code,
		Rule:        scan.RuleHexHoundPolicy,
		Explanation: detail + " This is a HexHound security/resource-policy Indicator, not proof that the file is malicious.",
	}
}
