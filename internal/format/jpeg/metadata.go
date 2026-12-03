package jpeg

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

const markerAPP1 byte = 0xE1

const (
	CodeMetadataURL        = "jpeg.metadata_url"
	CodeMetadataMalformed  = "jpeg.metadata_malformed"
	CodePolicyMetadataSize = "jpeg.policy_metadata_size"
)

var (
	jfifPrefix = []byte("JFIF\x00")
	exifPrefix = []byte("Exif\x00")
	xmpPrefix  = []byte("http://ns.adobe.com/xap/1.0/\x00")

	// Go's regexp engine (RE2) runs in linear time O(n), avoiding ReDoS on untrusted bytes.
	urlPattern = regexp.MustCompile(`(?i)\b(?:https?|ftp|file|ws|wss)://[^\s<>"'\x00-\x1f\x7f]+`)
)

// isMetadataMarker reports whether marker is COM (0xFE) or APP0..APP15 (0xE0..0xEF).
func isMetadataMarker(marker byte) bool {
	return marker == markerCOM || (marker >= markerAPP0 && marker <= markerAPPF)
}

// inspectMetadataSegment validates known JFIF/EXIF headers inside COM and APPn
// segments and extracts deduplicated embedded URLs.
func inspectMetadataSegment(marker byte, data []byte, seenURLs map[string]struct{}) []scan.Finding {
	var findings []scan.Finding

	// 1. Validate well-known APP0 (JFIF) and APP1 (EXIF) binary headers.
	switch marker {
	case markerAPP0:
		if bytes.HasPrefix(data, jfifPrefix) {
			if len(data) < 14 {
				findings = append(findings, specFinding(
					CodeMetadataMalformed,
					fmt.Sprintf("APP0 (JFIF) segment payload is %d bytes; a valid JFIF header requires at least 14 bytes.", len(data)),
				))
			} else {
				xThumb := int(data[12])
				yThumb := int(data[13])
				required := 14 + 3*xThumb*yThumb
				if required > len(data) {
					findings = append(findings, specFinding(
						CodeMetadataMalformed,
						fmt.Sprintf("APP0 (JFIF) declares a %dx%d RGB thumbnail requiring %d bytes, but segment payload is only %d bytes.", xThumb, yThumb, required, len(data)),
					))
				}
			}
		}

	case markerAPP1:
		if bytes.HasPrefix(data, exifPrefix) {
			if len(data) < 10 || data[5] != 0x00 || !hasValidTIFFHeader(data[6:]) {
				findings = append(findings, specFinding(
					CodeMetadataMalformed,
					"APP1 (EXIF) segment lacks a valid Exif\\x00\\x00 prefix followed by a TIFF endianness header (II*\\x00 or MM\\x00*).",
				))
			}
		}
	}

	// 2. Scan payload for embedded URLs (skipping the fixed APP1 XMP magic signature itself).
	scanBytes := data
	if marker == markerAPP1 && bytes.HasPrefix(data, xmpPrefix) {
		scanBytes = data[len(xmpPrefix):]
	}

	label := segmentLabel(marker, data)
	for _, u := range extractURLs(scanBytes, seenURLs) {
		findings = append(findings, metadataURLFinding(label, u))
	}

	return findings
}

func segmentLabel(marker byte, data []byte) string {
	if marker == markerCOM {
		return "COM"
	}
	if marker == markerAPP0 && bytes.HasPrefix(data, jfifPrefix) {
		return "APP0 (JFIF)"
	}
	if marker == markerAPP1 {
		if bytes.HasPrefix(data, exifPrefix) {
			return "APP1 (EXIF)"
		}
		if bytes.HasPrefix(data, xmpPrefix) {
			return "APP1 (XMP)"
		}
	}
	if marker >= markerAPP0 && marker <= markerAPPF {
		return fmt.Sprintf("APP%d", marker-markerAPP0)
	}
	return fmt.Sprintf("0xFF%02X", marker)
}

func hasValidTIFFHeader(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	return (data[0] == 'I' && data[1] == 'I' && data[2] == 0x2A && data[3] == 0x00) ||
		(data[0] == 'M' && data[1] == 'M' && data[2] == 0x00 && data[3] == 0x2A)
}

func extractURLs(payload []byte, seen map[string]struct{}) []string {
	matches := urlPattern.FindAll(payload, -1)
	if len(matches) == 0 {
		return nil
	}
	if seen == nil {
		seen = make(map[string]struct{}, len(matches))
	}
	var urls []string
	for _, m := range matches {
		cleaned := strings.TrimRight(string(m), `.,;:!?)'"]}`)
		if cleaned == "" {
			continue
		}
		if _, exists := seen[cleaned]; !exists {
			seen[cleaned] = struct{}{}
			urls = append(urls, cleaned)
		}
	}
	return urls
}

func metadataURLFinding(segment, rawURL string) scan.Finding {
	return scan.Finding{
		Kind: scan.FindingKindIndicator,
		Code: CodeMetadataURL,
		Rule: scan.RuleHexHoundPolicy,
		Explanation: fmt.Sprintf(
			"Embedded URL %q found in JPEG %s metadata segment. This is a HexHound content-inspection Indicator: embedded URLs in image metadata may belong to legitimate camera/editor schemas or external tracking/payload hosts, and do not by themselves prove malicious intent.",
			rawURL, segment,
		),
	}
}
