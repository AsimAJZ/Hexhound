package jpeg

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

const (
	CodeSignatureInvalid     = "jpeg.signature_invalid"
	CodeMarkerExpected       = "jpeg.marker_expected"
	CodeMarkerInvalid        = "jpeg.marker_invalid"
	CodeUnexpectedSOI        = "jpeg.unexpected_soi"
	CodeUnexpectedRST        = "jpeg.unexpected_rst"
	CodeSegmentInvalidLength = "jpeg.segment_invalid_length"
	CodeSegmentTruncated     = "jpeg.segment_truncated"
	CodeSOFMissing           = "jpeg.sof_missing"
	CodeSOSMissing           = "jpeg.sos_missing"
	CodeEOIMissing           = "jpeg.eoi_missing"
	CodeTrailingDataAfterEOI = "jpeg.trailing_data_after_eoi"
	CodePolicySegmentCount   = "jpeg.policy_segment_count"
	CodePolicyScanCount      = "jpeg.policy_scan_count"
	CodePolicyEntropySize    = "jpeg.policy_entropy_size"
)

// Result is the complete output of the JPEG format analyzer for one scanned file.
type Result struct {
	Findings     []scan.Finding
	Status       scan.AnalysisStatus
	StatusReason string
}

// AnalyzeFile opens path and runs the full static JPEG marker-stream analyzer.
func AnalyzeFile(path string) Result {
	file, err := os.Open(path)
	if err != nil {
		return Result{
			Status:       scan.StatusIncomplete,
			StatusReason: fmt.Sprintf("opening JPEG file: %v", err),
		}
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return Result{
			Status:       scan.StatusIncomplete,
			StatusReason: fmt.Sprintf("stat JPEG file: %v", err),
		}
	}

	return Analyze(file, info.Size())
}

// Analyze inspects a JPEG byte stream from ra up to fileSize bytes.
func Analyze(ra io.ReaderAt, fileSize int64) Result {
	res := Result{
		Status: scan.StatusComplete,
	}

	ioErr := &ioErrorTracker{}
	sr := io.NewSectionReader(ra, 0, fileSize)
	r := &streamReader{
		br:      bufio.NewReaderSize(&trackedReader{r: sr, tracker: ioErr}, scanBufSize),
		tracker: ioErr,
	}

	// 1. Validate leading 2-byte SOI marker (0xFF 0xD8).
	var soi [2]byte
	if err := r.readFull(soi[:]); err != nil {
		if ioErr.err != nil {
			return incompleteResult(res, fmt.Sprintf("reading JPEG SOI marker: %v", ioErr.err))
		}
		res.Findings = append(res.Findings, specFinding(
			CodeSignatureInvalid,
			fmt.Sprintf("File is %d bytes; leading 2 bytes do not contain a valid JPEG SOI marker (0xFFD8).", fileSize),
		))
		return res
	}
	if soi[0] != 0xFF || soi[1] != markerSOI {
		res.Findings = append(res.Findings, specFinding(
			CodeSignatureInvalid,
			fmt.Sprintf("Leading 2 bytes (0x%02X%02X) do not match the required JPEG SOI marker (0xFFD8).", soi[0], soi[1]),
		))
		return res
	}

	var (
		hasSOF            bool
		frame             Frame
		needDNL           bool
		segmentCount      int
		scanCount         int
		metadataBytesRead int64
		entropyBytesRead  int64
		seenURLs          = make(map[string]struct{})
		hasPendingMarker  bool
		pendingMarker     byte
	)

	// 2. Walk JPEG marker segments until EOI or EOF.
	for {
		var marker byte
		if hasPendingMarker {
			marker = pendingMarker
			hasPendingMarker = false
		} else {
			b, err := r.readByte()
			if err != nil {
				if ioErr.err != nil {
					return incompleteResult(res, fmt.Sprintf("reading next JPEG marker: %v", ioErr.err))
				}
				res.Findings = append(res.Findings, specFinding(
					CodeEOIMissing,
					"JPEG stream reached EOF before encountering an EOI (0xFFD9) marker.",
				))
				return res
			}
			if b != 0xFF {
				res.Findings = append(res.Findings, specFinding(
					CodeMarkerExpected,
					fmt.Sprintf("Expected 0xFF marker prefix at byte offset %d, found 0x%02X.", r.pos-1, b),
				))
				return res
			}

			// Consume legal 0xFF fill bytes before the marker type byte.
			for {
				b, err = r.readByte()
				if err != nil {
					if ioErr.err != nil {
						return incompleteResult(res, fmt.Sprintf("reading JPEG marker type byte: %v", ioErr.err))
					}
					res.Findings = append(res.Findings, specFinding(
						CodeSegmentTruncated,
						"JPEG stream ended immediately after 0xFF marker prefix.",
					))
					return res
				}
				if b != 0xFF {
					marker = b
					break
				}
			}
		}

		if marker == 0x00 {
			res.Findings = append(res.Findings, specFinding(
				CodeMarkerInvalid,
				fmt.Sprintf("Found invalid stuffed marker 0xFF00 outside entropy-coded scan data at byte offset %d.", r.pos-2),
			))
			return res
		}

		segmentCount++
		if segmentCount > MaxSegmentCount {
			res.Findings = append(res.Findings, policyFinding(
				CodePolicySegmentCount,
				fmt.Sprintf("JPEG marker count exceeded HexHound's %d-segment limit.", MaxSegmentCount),
			))
			return incompleteResult(res, fmt.Sprintf("marker count exceeded %d-segment policy cap", MaxSegmentCount))
		}

		// Handle standalone markers (no 2-byte length field).
		switch {
		case marker == markerEOI:
			if !hasSOF {
				res.Findings = append(res.Findings, specFinding(
					CodeSOFMissing,
					"JPEG stream reached EOI without a valid Start of Frame (SOF) marker.",
				))
			} else if needDNL {
				res.Findings = append(res.Findings, specFinding(
					CodeSOFInvalidDimensions,
					"SOF declared image height 0, but no valid DNL (0xFFDC) marker supplied the line count before EOI.",
				))
			}
			if scanCount == 0 {
				res.Findings = append(res.Findings, specFinding(
					CodeSOSMissing,
					"JPEG stream reached EOI without any Start of Scan (SOS) image data.",
				))
			}
			if r.pos < fileSize {
				res.Findings = append(res.Findings, specFinding(
					CodeTrailingDataAfterEOI,
					fmt.Sprintf("Found %d trailing byte(s) after JPEG EOI (0xFFD9) marker.", fileSize-r.pos),
				))
			}
			return res

		case marker == markerSOI:
			res.Findings = append(res.Findings, specFinding(
				CodeUnexpectedSOI,
				fmt.Sprintf("Encountered unexpected duplicate SOI (0xFFD8) marker at byte offset %d.", r.pos-2),
			))
			return res

		case marker >= markerRST0 && marker <= markerRST7:
			res.Findings = append(res.Findings, specFinding(
				CodeUnexpectedRST,
				fmt.Sprintf("Encountered restart marker RST%d (0xFF%02X) outside entropy-coded scan data at byte offset %d.", marker-markerRST0, marker, r.pos-2),
			))
			return res

		case marker == markerTEM:
			continue
		}

		// Variable-length segment: read 2-byte big-endian length (includes the 2 length bytes).
		var lenBuf [2]byte
		if err := r.readFull(lenBuf[:]); err != nil {
			if ioErr.err != nil {
				return incompleteResult(res, fmt.Sprintf("reading length for marker 0xFF%02X: %v", marker, ioErr.err))
			}
			res.Findings = append(res.Findings, specFinding(
				CodeSegmentTruncated,
				fmt.Sprintf("JPEG segment 0xFF%02X truncated while reading 2-byte length.", marker),
			))
			return res
		}

		segLen := binary.BigEndian.Uint16(lenBuf[:])
		if segLen < 2 {
			res.Findings = append(res.Findings, specFinding(
				CodeSegmentInvalidLength,
				fmt.Sprintf("JPEG segment 0xFF%02X declares length %d; minimum valid segment length is 2.", marker, segLen),
			))
			return res
		}

		payloadLen := int(segLen) - 2
		if int64(payloadLen) > fileSize-r.pos {
			res.Findings = append(res.Findings, specFinding(
				CodeSegmentTruncated,
				fmt.Sprintf("JPEG segment 0xFF%02X declares %d payload bytes, exceeding remaining %d bytes in file.", marker, payloadLen, fileSize-r.pos),
			))
			return res
		}

		switch {
		case isSOFMarker(marker):
			payload := make([]byte, payloadLen)
			if err := r.readFull(payload); err != nil {
				return handleSegmentReadError(res, marker, ioErr)
			}
			if hasSOF {
				res.Findings = append(res.Findings, specFinding(
					CodeSOFDuplicate,
					fmt.Sprintf("Encountered duplicate Start of Frame marker (0xFF%02X); single-frame JPEG allows one SOF.", marker),
				))
				return res
			}
			out := parseSOF(marker, payload)
			res.Findings = append(res.Findings, out.findings...)
			if out.policyTrip {
				return incompleteResult(res, fmt.Sprintf("declared JPEG pixel count exceeded %d-pixel policy cap", MaxPixelCount))
			}
			if !out.usable {
				return res
			}
			frame = out.frame
			hasSOF = true
			needDNL = frame.Height == 0

		case marker == markerDRI:
			payload := make([]byte, payloadLen)
			if err := r.readFull(payload); err != nil {
				return handleSegmentReadError(res, marker, ioErr)
			}
			res.Findings = append(res.Findings, validateDRI(payload)...)

		case marker == markerDNL:
			payload := make([]byte, payloadLen)
			if err := r.readFull(payload); err != nil {
				return handleSegmentReadError(res, marker, ioErr)
			}
			lines, dnlFindings := validateDNL(payload)
			res.Findings = append(res.Findings, dnlFindings...)
			if lines > 0 && hasSOF && needDNL {
				frame.Height = lines
				needDNL = false
				pixels := uint64(frame.Width) * uint64(frame.Height)
				if pixels > MaxPixelCount {
					res.Findings = append(res.Findings, policyFinding(
						CodePolicyPixelCount,
						fmt.Sprintf("Declared JPEG dimensions %dx%d (%d pixels via DNL) exceed HexHound's %d-pixel limit.", frame.Width, frame.Height, pixels, MaxPixelCount),
					))
					return incompleteResult(res, fmt.Sprintf("declared JPEG pixel count exceeded %d-pixel policy cap", MaxPixelCount))
				}
			}

		case marker == markerSOS:
			scanCount++
			if scanCount > MaxScanCount {
				res.Findings = append(res.Findings, policyFinding(
					CodePolicyScanCount,
					fmt.Sprintf("JPEG scan count exceeded HexHound's %d-scan limit.", MaxScanCount),
				))
				return incompleteResult(res, fmt.Sprintf("scan count exceeded %d-scan policy cap", MaxScanCount))
			}
			payload := make([]byte, payloadLen)
			if err := r.readFull(payload); err != nil {
				return handleSegmentReadError(res, marker, ioErr)
			}
			sosFindings := validateSOS(payload, hasSOF, frame)
			res.Findings = append(res.Findings, sosFindings...)
			if len(sosFindings) > 0 {
				return res
			}

			nextMarker, entropyStatus, err := scanEntropyData(r, &entropyBytesRead)
			if err != nil {
				if ioErr.err != nil {
					return incompleteResult(res, fmt.Sprintf("reading JPEG entropy scan data: %v", ioErr.err))
				}
				switch entropyStatus {
				case entropyLimitExceeded:
					res.Findings = append(res.Findings, policyFinding(
						CodePolicyEntropySize,
						fmt.Sprintf("Entropy-coded JPEG scan data exceeded HexHound's %d-byte limit.", MaxEntropyScanBytes),
					))
					return incompleteResult(res, fmt.Sprintf("entropy scan size exceeded %d-byte policy cap", MaxEntropyScanBytes))
				case entropyInvalidStuffing:
					res.Findings = append(res.Findings, specFinding(
						CodeMarkerInvalid,
						fmt.Sprintf("Encountered invalid padded 0xFF 0x00 sequence inside entropy-coded scan data at byte offset %d.", r.pos-1),
					))
					return res
				default:
					res.Findings = append(res.Findings, specFinding(
						CodeEOIMissing,
						"JPEG entropy-coded scan data reached EOF before encountering a terminating marker or EOI (0xFFD9).",
					))
					return res
				}
			}
			pendingMarker = nextMarker
			hasPendingMarker = true

		case isMetadataMarker(marker):
			if metadataBytesRead+int64(payloadLen) > MaxMetadataTotalBytes {
				res.Findings = append(res.Findings, policyFinding(
					CodePolicyMetadataSize,
					fmt.Sprintf("Cumulative JPEG metadata size exceeded HexHound's %d-byte inspection limit.", MaxMetadataTotalBytes),
				))
				return incompleteResult(res, fmt.Sprintf("metadata size exceeded %d-byte policy cap", MaxMetadataTotalBytes))
			}
			payload := make([]byte, payloadLen)
			if err := r.readFull(payload); err != nil {
				return handleSegmentReadError(res, marker, ioErr)
			}
			metadataBytesRead += int64(payloadLen)
			res.Findings = append(res.Findings, inspectMetadataSegment(marker, payload, seenURLs)...)

		default:
			// Stream-skip non-metadata table/extension segments (DQT, DHT, DAC, etc.) without allocating.
			if err := r.discard(int64(payloadLen)); err != nil {
				return handleSegmentReadError(res, marker, ioErr)
			}
		}
	}
}

type entropyErrorKind int

const (
	entropyEOF entropyErrorKind = iota
	entropyLimitExceeded
	entropyInvalidStuffing
)

var (
	errEntropyLimit          = errors.New("entropy scan size limit exceeded")
	errEntropyInvalidStuffed = errors.New("invalid padded 0xFF 0x00 sequence in entropy data")
)

// scanEntropyData streams raw entropy-coded scan bytes after SOS, skipping
// byte-stuffed 0xFF 0x00 pairs and RST0..RST7 markers, and returns the next
// non-restart marker byte that terminates the scan.
func scanEntropyData(r *streamReader, totalBytes *int64) (byte, entropyErrorKind, error) {
	for {
		b, err := r.readByte()
		if err != nil {
			return 0, entropyEOF, err
		}
		*totalBytes++
		if *totalBytes > MaxEntropyScanBytes {
			return 0, entropyLimitExceeded, errEntropyLimit
		}

		if b != 0xFF {
			continue
		}

		// Saw 0xFF: read the following byte(s) to distinguish byte-stuffing,
		// restart markers, fill bytes, and terminating markers.
		ffCount := 1
		for {
			next, err := r.readByte()
			if err != nil {
				return 0, entropyEOF, err
			}
			*totalBytes++
			if *totalBytes > MaxEntropyScanBytes {
				return 0, entropyLimitExceeded, errEntropyLimit
			}

			if next == 0xFF {
				ffCount++
				continue
			}

			if next == 0x00 {
				if ffCount == 1 {
					// Legal byte-stuffed literal 0xFF inside entropy data.
					break
				}
				return 0, entropyInvalidStuffing, errEntropyInvalidStuffed
			}

			if next >= markerRST0 && next <= markerRST7 {
				// Legal restart marker inside entropy data; keep scanning.
				break
			}

			// Reached a real marker that terminates this scan.
			return next, 0, nil
		}
	}
}

func handleSegmentReadError(res Result, marker byte, ioErr *ioErrorTracker) Result {
	if ioErr.err != nil {
		return incompleteResult(res, fmt.Sprintf("reading JPEG segment 0xFF%02X: %v", marker, ioErr.err))
	}
	res.Findings = append(res.Findings, specFinding(
		CodeSegmentTruncated,
		fmt.Sprintf("JPEG segment 0xFF%02X ended unexpectedly before all payload bytes were read.", marker),
	))
	return res
}

func incompleteResult(res Result, reason string) Result {
	res.Status = scan.StatusIncomplete
	res.StatusReason = reason
	return res
}

type ioErrorTracker struct {
	err error
}

type trackedReader struct {
	r       io.Reader
	tracker *ioErrorTracker
}

func (t *trackedReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && t.tracker.err == nil {
		t.tracker.err = err
	}
	return n, err
}

type streamReader struct {
	br      *bufio.Reader
	pos     int64
	tracker *ioErrorTracker
}

func (s *streamReader) readByte() (byte, error) {
	b, err := s.br.ReadByte()
	if err == nil {
		s.pos++
	}
	return b, err
}

func (s *streamReader) readFull(buf []byte) error {
	n, err := io.ReadFull(s.br, buf)
	s.pos += int64(n)
	return err
}

func (s *streamReader) discard(n int64) error {
	written, err := io.CopyN(io.Discard, s.br, n)
	s.pos += written
	return err
}
