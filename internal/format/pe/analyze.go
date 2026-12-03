package pe

import (
	"fmt"
	"io"
	"math"
	"os"
	"strings"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

const (
	CodeOverlayPresent     = "pe.overlay_present"
	CodeOverlayHighEntropy = "pe.overlay_high_entropy"
)

// Result is the complete output of the PE format analyzer for one scanned file.
type Result struct {
	Findings     []scan.Finding
	Status       scan.AnalysisStatus
	StatusReason string
}

// AnalyzeFile opens path and runs the full static PE analyzer (DOS/COFF/Optional
// headers, section bounds/RWX/entropy, and Authenticode-aware overlay checks).
func AnalyzeFile(path string) Result {
	file, err := os.Open(path)
	if err != nil {
		return Result{
			Status:       scan.StatusIncomplete,
			StatusReason: fmt.Sprintf("opening PE file: %v", err),
		}
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return Result{
			Status:       scan.StatusIncomplete,
			StatusReason: fmt.Sprintf("stat PE file: %v", err),
		}
	}

	return Analyze(file, info.Size())
}

// Analyze inspects a PE binary from ra up to fileSize bytes without executing it.
func Analyze(ra io.ReaderAt, fileSize int64) Result {
	hdrRes := ParseHeaders(ra, fileSize)
	res := Result{
		Findings:     hdrRes.Findings,
		Status:       hdrRes.Status,
		StatusReason: hdrRes.StatusReason,
	}
	if !hdrRes.CanWalkSections {
		return res
	}

	secRes := InspectSections(ra, fileSize, hdrRes.Headers)
	res.Findings = append(res.Findings, secRes.Findings...)
	if secRes.Status == scan.StatusIncomplete && res.Status != scan.StatusIncomplete {
		res.Status = scan.StatusIncomplete
		res.StatusReason = secRes.StatusReason
	}

	// Skip overlay arithmetic if the section table itself was empty or had out-of-bounds
	// raw sections, since MaxRawEnd cannot reliably define the image boundary.
	if hasPEFindingCode(secRes.Findings, CodeNoSections) || hasPEFindingCode(secRes.Findings, CodeSectionBoundsInvalid) {
		return res
	}

	skipEntropy := res.Status == scan.StatusIncomplete
	overlayFindings, overlayErr := inspectOverlay(ra, fileSize, hdrRes.Headers, secRes.MaxRawEnd, skipEntropy)
	res.Findings = append(res.Findings, overlayFindings...)
	if overlayErr != nil && res.Status != scan.StatusIncomplete {
		res.Status = scan.StatusIncomplete
		res.StatusReason = fmt.Sprintf("computing PE overlay entropy: %v", overlayErr)
	}

	return res
}

type overlayRegion struct {
	label  string
	offset uint64
	size   uint64
}

func inspectOverlay(
	ra io.ReaderAt,
	fileSize int64,
	hdr Headers,
	maxRawEnd uint64,
	skipEntropy bool,
) ([]scan.Finding, error) {
	if fileSize <= 0 {
		return nil, nil
	}
	uFileSize := uint64(fileSize)

	imageEnd := uint64(hdr.SectionTableEnd)
	if uint64(hdr.SizeOfHeaders) <= uFileSize && uint64(hdr.SizeOfHeaders) > imageEnd {
		imageEnd = uint64(hdr.SizeOfHeaders)
	}
	if maxRawEnd > imageEnd {
		imageEnd = maxRawEnd
	}

	var (
		findings []scan.Finding
		regions  []overlayRegion
	)

	switch {
	case hdr.SecurityDirValid:
		certStart := hdr.SecurityDirOffset
		certEnd := hdr.SecurityDirOffset + hdr.SecurityDirSize

		if certStart < imageEnd {
			findings = append(findings, specFinding(
				CodeSecurityDirInvalid,
				fmt.Sprintf("Security Directory (offset %d, size %d) overlaps PE section data ending at offset %d; the certificate table must follow all sections.", certStart, hdr.SecurityDirSize, imageEnd),
			))
			tailStart := imageEnd
			if certEnd > tailStart {
				tailStart = certEnd
			}
			if uFileSize > tailStart {
				regions = append(regions, overlayRegion{
					label:  "after PE sections and Security Directory",
					offset: tailStart,
					size:   uFileSize - tailStart,
				})
			}
		} else {
			// Legitimate signed PEs may pad up to 7 bytes before the 8-byte-aligned certificate table.
			if certStart > alignUp8(imageEnd) {
				regions = append(regions, overlayRegion{
					label:  "between last PE section and Authenticode Security Directory",
					offset: imageEnd,
					size:   certStart - imageEnd,
				})
			}
			if uFileSize > certEnd {
				regions = append(regions, overlayRegion{
					label:  "after Authenticode Security Directory",
					offset: certEnd,
					size:   uFileSize - certEnd,
				})
			}
		}

	default:
		if uFileSize > imageEnd {
			regions = append(regions, overlayRegion{
				label:  "after last PE section",
				offset: imageEnd,
				size:   uFileSize - imageEnd,
			})
		}
	}

	if len(regions) == 0 {
		return findings, nil
	}

	var (
		totalOverlay uint64
		parts        = make([]string, 0, len(regions))
	)
	for _, r := range regions {
		totalOverlay += r.size
		parts = append(parts, fmt.Sprintf("%d byte(s) at offset %d (%s)", r.size, r.offset, r.label))
	}

	findings = append(findings, policyFinding(
		CodeOverlayPresent,
		fmt.Sprintf("Detected %d unexplained PE overlay byte(s): %s; overlays can belong to installers or self-extracting archives, or carry appended payloads outside mapped sections.", totalOverlay, strings.Join(parts, "; ")),
	))

	if skipEntropy {
		return findings, nil
	}

	var (
		scratch         []byte
		highEntropyDesc []string
	)
	for _, r := range regions {
		if r.size < MinSectionBytesForEntropy {
			continue
		}
		if scratch == nil {
			scratch = make([]byte, scanBufSize)
		}
		toScan := int64(r.size)
		if toScan > MaxEntropyScanPerSection {
			toScan = MaxEntropyScanPerSection
		}
		ent, err := streamShannonEntropy(ra, int64(r.offset), toScan, scratch)
		if err != nil {
			return findings, err
		}
		if ent > HighEntropyThreshold {
			highEntropyDesc = append(highEntropyDesc, fmt.Sprintf("%s (%.2f bits/byte, %d bytes)", r.label, ent, r.size))
		}
	}

	if len(highEntropyDesc) > 0 {
		findings = append(findings, policyFinding(
			CodeOverlayHighEntropy,
			fmt.Sprintf("Detected high-entropy PE overlay exceeding %.1f bits/byte: %s; elevated overlay entropy can indicate an appended packed, compressed, or encrypted payload.", HighEntropyThreshold, strings.Join(highEntropyDesc, "; ")),
		))
	}

	return findings, nil
}

func alignUp8(v uint64) uint64 {
	rem := v % 8
	if rem == 0 {
		return v
	}
	if v > math.MaxUint64-(8-rem) {
		return math.MaxUint64
	}
	return v + (8 - rem)
}

func hasPEFindingCode(findings []scan.Finding, code string) bool {
	for _, f := range findings {
		if f.Code == code {
			return true
		}
	}
	return false
}
