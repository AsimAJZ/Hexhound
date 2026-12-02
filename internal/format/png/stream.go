package png

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

var pngSignature = []byte{137, 80, 78, 71, 13, 10, 26, 10}

const (
	CodeSignatureInvalid          = "png.signature_invalid"
	CodeChunkTruncated            = "png.chunk_truncated"
	CodeChunkLengthOverflow       = "png.chunk_length_overflow"
	CodeChunkTypeInvalid          = "png.chunk_type_invalid"
	CodeChunkCRCMismatch          = "png.chunk_crc_mismatch"
	CodeUnknownCriticalChunk      = "png.unknown_critical_chunk"
	CodeIHDRMissing               = "png.ihdr_missing"
	CodeIHDRNotFirst              = "png.ihdr_not_first"
	CodeIHDRDuplicate             = "png.ihdr_duplicate"
	CodeIHDRLengthInvalid         = "png.ihdr_length_invalid"
	CodeIHDRInvalidWidth          = "png.ihdr_invalid_width"
	CodeIHDRInvalidHeight         = "png.ihdr_invalid_height"
	CodeIHDRInvalidColorType      = "png.ihdr_invalid_color_type"
	CodeIHDRInvalidBitDepth       = "png.ihdr_invalid_bit_depth"
	CodeIHDRInvalidCompression    = "png.ihdr_invalid_compression"
	CodeIHDRInvalidFilter         = "png.ihdr_invalid_filter"
	CodeIHDRInvalidInterlace      = "png.ihdr_invalid_interlace"
	CodeIHDRDimensionOverflow     = "png.ihdr_dimension_overflow"
	CodePLTEMissing               = "png.plte_missing"
	CodePLTEDuplicate             = "png.plte_duplicate"
	CodePLTEForbidden             = "png.plte_forbidden"
	CodePLTEAfterIDAT             = "png.plte_after_idat"
	CodePLTEAfterTRNS             = "png.plte_after_trns"
	CodePLTELengthInvalid         = "png.plte_length_invalid"
	CodePLTEExceedsBitDepth       = "png.plte_exceeds_bit_depth"
	CodeTRNSDuplicate             = "png.trns_duplicate"
	CodeTRNSForbidden             = "png.trns_forbidden"
	CodeTRNSAfterIDAT             = "png.trns_after_idat"
	CodeTRNSBeforePLTE            = "png.trns_before_plte"
	CodeTRNSLengthInvalid         = "png.trns_length_invalid"
	CodeTRNSSampleOutOfRange      = "png.trns_sample_out_of_range"
	CodeIDATMissing               = "png.idat_missing"
	CodeIDATNonConsecutive        = "png.idat_non_consecutive"
	CodeIENDMissing               = "png.iend_missing"
	CodeIENDLengthNonZero         = "png.iend_length_nonzero"
	CodeTrailingDataAfterIEND     = "png.trailing_data_after_iend"
	CodePolicyIDATChunkSize       = "png.policy_idat_chunk_size"
	CodePolicyIDATTotalCompressed = "png.policy_idat_total_compressed"
)

// IDATSpan records the byte offset and length of one IDAT chunk payload
// so Step 3 can stream-decompress IDAT chunks without buffering up to 64 MiB in RAM.
type IDATSpan struct {
	Offset int64
	Length uint32
}

// StreamResult holds the outcome of PNG chunk-stream validation (before IDAT inflation).
type StreamResult struct {
	IHDR                IHDR
	HasValidIHDR        bool
	IDATSpans           []IDATSpan
	TotalCompressedIDAT int64
	Findings            []scan.Finding
	Status              scan.AnalysisStatus
	StatusReason        string
	CanInflate          bool
}

// InspectStream validates the PNG signature, IHDR prerequisites, chunk stream,
// streaming CRCs, PLTE/tRNS structural rules, IDAT spans, and IEND.
// It does not decompress IDAT data; CanInflate indicates whether Step 3 may safely proceed.
func InspectStream(r io.ReadSeeker, fileSize int64) StreamResult {
	res := StreamResult{
		Status: scan.StatusComplete,
	}

	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return incompleteStream(res, fmt.Sprintf("seeking to start of PNG stream: %v", err))
	}

	// 1. PNG 8-byte signature.
	var sig [8]byte
	if _, err := io.ReadFull(r, sig[:]); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			res.Findings = append(res.Findings, specFinding(
				CodeSignatureInvalid,
				"File is shorter than the 8-byte PNG signature.",
			))
			return res
		}
		return incompleteStream(res, fmt.Sprintf("reading PNG signature: %v", err))
	}
	if !bytes.Equal(sig[:], pngSignature) {
		res.Findings = append(res.Findings, specFinding(
			CodeSignatureInvalid,
			"Leading 8 bytes do not match the required PNG signature.",
		))
		return res
	}

	scratch := make([]byte, crcStreamBufSize)
	var hdrBuf [8]byte

	chunkIndex := 0
	seenIHDR := false
	seenPLTE := false
	plteValid := false
	plteEntries := 0
	seenTRNS := false
	seenIDAT := false
	idatEnded := false
	seenIEND := false
	canInflate := true

	for {
		n, err := io.ReadFull(r, hdrBuf[:])
		if err == io.EOF && n == 0 {
			if !seenIHDR {
				res.Findings = append(res.Findings, specFinding(
					CodeIHDRMissing,
					"PNG stream ended immediately after the signature with no IHDR chunk.",
				))
				return res
			}
			if !seenIEND {
				res.Findings = append(res.Findings, specFinding(
					CodeIENDMissing,
					"PNG stream reached end of file without an IEND chunk.",
				))
				canInflate = false
			}
			break
		}
		if err == io.ErrUnexpectedEOF || (err == io.EOF && n > 0) {
			res.Findings = append(res.Findings, specFinding(
				CodeChunkTruncated,
				"PNG chunk header is truncated before 8 bytes.",
			))
			return res
		}
		if err != nil {
			return incompleteStream(res, fmt.Sprintf("reading PNG chunk header: %v", err))
		}

		chunkLen := binary.BigEndian.Uint32(hdrBuf[0:4])
		chunkTypeBytes := hdrBuf[4:8]
		chunkType := string(chunkTypeBytes)

		if chunkLen > maxPNGDimension {
			res.Findings = append(res.Findings, specFinding(
				CodeChunkLengthOverflow,
				fmt.Sprintf("Chunk %q declares length %d, exceeding the PNG specification maximum of %d.", chunkType, chunkLen, maxPNGDimension),
			))
			return res
		}

		dataOffset, err := r.Seek(0, io.SeekCurrent)
		if err != nil {
			return incompleteStream(res, fmt.Sprintf("getting offset for chunk %q: %v", chunkType, err))
		}

		remaining := fileSize - dataOffset
		if remaining < 4 || int64(chunkLen) > remaining-4 {
			res.Findings = append(res.Findings, specFinding(
				CodeChunkTruncated,
				fmt.Sprintf("Chunk %q declares %d data bytes plus 4-byte CRC, exceeding remaining file size (%d bytes).", chunkType, chunkLen, remaining),
			))
			return res
		}

		if !isValidChunkType(chunkTypeBytes) {
			res.Findings = append(res.Findings, specFinding(
				CodeChunkTypeInvalid,
				fmt.Sprintf("Chunk type bytes %x contain non-ASCII-letter characters prohibited by the PNG specification.", chunkTypeBytes),
			))
			// Verify CRC over declared bytes and fail closed.
			crcOK, crcErr := verifyChunkCRCStream(r, chunkTypeBytes, int64(chunkLen), scratch)
			if crcErr != nil {
				return incompleteStream(res, fmt.Sprintf("reading invalid chunk type payload: %v", crcErr))
			}
			if !crcOK {
				res.Findings = append(res.Findings, specFinding(
					CodeChunkCRCMismatch,
					fmt.Sprintf("Chunk with invalid type bytes %x failed CRC verification.", chunkTypeBytes),
				))
			}
			return res
		}

		// First chunk MUST be IHDR. Fail closed if any IHDR prerequisite fails.
		if chunkIndex == 0 {
			if chunkType != "IHDR" {
				res.Findings = append(res.Findings, specFinding(
					CodeIHDRNotFirst,
					fmt.Sprintf("First chunk is %q; the PNG specification requires IHDR to be first.", chunkType),
				))
				return res
			}
			seenIHDR = true

			if chunkLen != ihdrDataLen {
				res.Findings = append(res.Findings, specFinding(
					CodeIHDRLengthInvalid,
					fmt.Sprintf("IHDR payload length is %d bytes; the PNG specification requires exactly %d bytes.", chunkLen, ihdrDataLen),
				))
				crcOK, crcErr := verifyChunkCRCStream(r, chunkTypeBytes, int64(chunkLen), scratch)
				if crcErr != nil {
					return incompleteStream(res, fmt.Sprintf("verifying IHDR CRC: %v", crcErr))
				}
				if !crcOK {
					res.Findings = append(res.Findings, specFinding(
						CodeChunkCRCMismatch,
						"IHDR chunk failed CRC verification.",
					))
				}
				return res
			}

			var ihdrBuf [ihdrDataLen]byte
			if _, err := io.ReadFull(r, ihdrBuf[:]); err != nil {
				return incompleteStream(res, fmt.Sprintf("reading IHDR data: %v", err))
			}
			var crcBuf [4]byte
			if _, err := io.ReadFull(r, crcBuf[:]); err != nil {
				return incompleteStream(res, fmt.Sprintf("reading IHDR CRC: %v", err))
			}

			crcOK := computeCRC(chunkTypeBytes, ihdrBuf[:]) == binary.BigEndian.Uint32(crcBuf[:])
			if !crcOK {
				res.Findings = append(res.Findings, specFinding(
					CodeChunkCRCMismatch,
					"IHDR chunk failed CRC verification.",
				))
			}

			ihdr, ihdrFindings, ihdrOK := parseAndValidateIHDR(ihdrBuf[:])
			res.Findings = append(res.Findings, ihdrFindings...)
			if !crcOK || !ihdrOK {
				return res
			}

			res.IHDR = ihdr
			res.HasValidIHDR = true
			chunkIndex++
			continue
		}

		// Track end of consecutive IDAT sequence when a non-IDAT chunk appears.
		if chunkType != "IDAT" && seenIDAT {
			idatEnded = true
		}

		switch chunkType {
		case "IHDR":
			res.Findings = append(res.Findings, specFinding(
				CodeIHDRDuplicate,
				"Multiple IHDR chunks found; the PNG specification allows only one IHDR chunk.",
			))
			crcOK, crcErr := verifyChunkCRCStream(r, chunkTypeBytes, int64(chunkLen), scratch)
			if crcErr != nil {
				return incompleteStream(res, fmt.Sprintf("verifying duplicate IHDR CRC: %v", crcErr))
			}
			if !crcOK {
				res.Findings = append(res.Findings, specFinding(
					CodeChunkCRCMismatch,
					"Duplicate IHDR chunk failed CRC verification.",
				))
			}
			return res

		case "PLTE":
			crcOK, crcErr := verifyChunkCRCStream(r, chunkTypeBytes, int64(chunkLen), scratch)
			if crcErr != nil {
				return incompleteStream(res, fmt.Sprintf("verifying PLTE CRC: %v", crcErr))
			}

			thisPLTEValid := true
			if !crcOK {
				res.Findings = append(res.Findings, specFinding(
					CodeChunkCRCMismatch,
					"PLTE chunk failed CRC verification.",
				))
				thisPLTEValid = false
				canInflate = false
			}
			if seenPLTE {
				res.Findings = append(res.Findings, specFinding(
					CodePLTEDuplicate,
					"Multiple PLTE chunks found; the PNG specification allows at most one PLTE chunk.",
				))
				thisPLTEValid = false
				canInflate = false
			}
			if res.IHDR.ColorType == 0 || res.IHDR.ColorType == 4 {
				res.Findings = append(res.Findings, specFinding(
					CodePLTEForbidden,
					fmt.Sprintf("PLTE chunk is forbidden for PNG color type %d.", res.IHDR.ColorType),
				))
				thisPLTEValid = false
			}
			if seenIDAT {
				res.Findings = append(res.Findings, specFinding(
					CodePLTEAfterIDAT,
					"PLTE chunk appears after IDAT; the PNG specification requires PLTE before the first IDAT.",
				))
				thisPLTEValid = false
				if res.IHDR.ColorType == 3 {
					canInflate = false
				}
			}
			if seenTRNS {
				res.Findings = append(res.Findings, specFinding(
					CodePLTEAfterTRNS,
					"PLTE chunk appears after tRNS; the PNG specification requires PLTE before tRNS.",
				))
				thisPLTEValid = false
			}
			if chunkLen == 0 || chunkLen > 768 || chunkLen%3 != 0 {
				res.Findings = append(res.Findings, specFinding(
					CodePLTELengthInvalid,
					fmt.Sprintf("PLTE length is %d bytes; the PNG specification requires 3..768 bytes divisible by 3.", chunkLen),
				))
				thisPLTEValid = false
				if res.IHDR.ColorType == 3 {
					canInflate = false
				}
			} else if res.IHDR.ColorType == 3 {
				entries := int(chunkLen / 3)
				maxEntries := 1 << res.IHDR.BitDepth
				if entries > maxEntries {
					res.Findings = append(res.Findings, specFinding(
						CodePLTEExceedsBitDepth,
						fmt.Sprintf("PLTE defines %d entries, exceeding the maximum %d entries allowed for color type 3 at bit depth %d.", entries, maxEntries, res.IHDR.BitDepth),
					))
					thisPLTEValid = false
					canInflate = false
				}
			}

			if !seenPLTE && thisPLTEValid {
				plteValid = true
				plteEntries = int(chunkLen / 3)
			}
			seenPLTE = true

		case "tRNS":
			trnsFindings, trnsErr := validateTRNS(r, chunkTypeBytes, chunkLen, res.IHDR, seenIDAT, seenPLTE, plteValid, plteEntries, seenTRNS, scratch)
			if trnsErr != nil {
				return incompleteStream(res, fmt.Sprintf("validating tRNS chunk: %v", trnsErr))
			}
			res.Findings = append(res.Findings, trnsFindings...)
			seenTRNS = true

		case "tEXt", "zTXt", "iTXt", "eXIf":
			metaOut, metaErr := inspectMetadataChunk(r, chunkTypeBytes, chunkLen, scratch)
			if metaErr != nil {
				return incompleteStream(res, fmt.Sprintf("inspecting %s metadata chunk: %v", chunkType, metaErr))
			}
			res.Findings = append(res.Findings, metaOut.findings...)
			if metaOut.incomplete {
				return incompleteStream(res, metaOut.incompleteReason)
			}

		case "IDAT":
			if idatEnded {
				res.Findings = append(res.Findings, specFinding(
					CodeIDATNonConsecutive,
					"Non-consecutive IDAT chunk found; the PNG specification requires all IDAT chunks to appear consecutively.",
				))
				canInflate = false
			}
			seenIDAT = true

			if chunkLen > MaxIDATChunkSize {
				res.Findings = append(res.Findings, policyFinding(
					CodePolicyIDATChunkSize,
					fmt.Sprintf("IDAT chunk length %d exceeds HexHound's %d-byte per-IDAT limit.", chunkLen, MaxIDATChunkSize),
				))
				return incompleteStream(res, fmt.Sprintf("IDAT chunk length %d exceeded %d-byte policy cap", chunkLen, MaxIDATChunkSize))
			}
			if res.TotalCompressedIDAT+int64(chunkLen) > MaxTotalCompressedIDATSize {
				res.Findings = append(res.Findings, policyFinding(
					CodePolicyIDATTotalCompressed,
					fmt.Sprintf("Total compressed IDAT length (%d + %d bytes) exceeds HexHound's %d-byte limit.", res.TotalCompressedIDAT, chunkLen, MaxTotalCompressedIDATSize),
				))
				return incompleteStream(res, fmt.Sprintf("total compressed IDAT bytes exceeded %d-byte policy cap", MaxTotalCompressedIDATSize))
			}

			crcOK, crcErr := verifyChunkCRCStream(r, chunkTypeBytes, int64(chunkLen), scratch)
			if crcErr != nil {
				return incompleteStream(res, fmt.Sprintf("verifying IDAT CRC: %v", crcErr))
			}
			if !crcOK {
				res.Findings = append(res.Findings, specFinding(
					CodeChunkCRCMismatch,
					"IDAT chunk failed CRC verification.",
				))
				canInflate = false
			}

			res.IDATSpans = append(res.IDATSpans, IDATSpan{
				Offset: dataOffset,
				Length: chunkLen,
			})
			res.TotalCompressedIDAT += int64(chunkLen)

		case "IEND":
			seenIEND = true
			if chunkLen != 0 {
				res.Findings = append(res.Findings, specFinding(
					CodeIENDLengthNonZero,
					fmt.Sprintf("IEND chunk has non-zero length %d; the PNG specification requires 0 bytes.", chunkLen),
				))
				canInflate = false
			}
			crcOK, crcErr := verifyChunkCRCStream(r, chunkTypeBytes, int64(chunkLen), scratch)
			if crcErr != nil {
				return incompleteStream(res, fmt.Sprintf("verifying IEND CRC: %v", crcErr))
			}
			if !crcOK {
				res.Findings = append(res.Findings, specFinding(
					CodeChunkCRCMismatch,
					"IEND chunk failed CRC verification.",
				))
				canInflate = false
			}

			afterIEND, err := r.Seek(0, io.SeekCurrent)
			if err != nil {
				return incompleteStream(res, fmt.Sprintf("checking trailing bytes after IEND: %v", err))
			}
			if afterIEND < fileSize {
				res.Findings = append(res.Findings, specFinding(
					CodeTrailingDataAfterIEND,
					fmt.Sprintf("Found %d trailing byte(s) after IEND; the PNG specification requires IEND to be the final chunk.", fileSize-afterIEND),
				))
			}
			goto done

		default:
			crcOK, crcErr := verifyChunkCRCStream(r, chunkTypeBytes, int64(chunkLen), scratch)
			if crcErr != nil {
				return incompleteStream(res, fmt.Sprintf("verifying CRC for chunk %q: %v", chunkType, crcErr))
			}
			if !crcOK {
				res.Findings = append(res.Findings, specFinding(
					CodeChunkCRCMismatch,
					fmt.Sprintf("Chunk %q failed CRC verification.", chunkType),
				))
			}
			if isCriticalChunk(chunkTypeBytes) {
				res.Findings = append(res.Findings, specFinding(
					CodeUnknownCriticalChunk,
					fmt.Sprintf("Encountered unknown critical chunk %q; image data cannot be safely interpreted without understanding all critical chunks.", chunkType),
				))
				return res
			}
			// Ancillary chunks other than tRNS are CRC-checked and skipped (ADR 0019).
		}

		chunkIndex++
	}

done:
	if !seenIDAT {
		res.Findings = append(res.Findings, specFinding(
			CodeIDATMissing,
			"PNG stream contains no IDAT chunks.",
		))
		canInflate = false
	}
	if res.IHDR.ColorType == 3 && !seenPLTE {
		res.Findings = append(res.Findings, specFinding(
			CodePLTEMissing,
			"PNG color type 3 (indexed-color) requires a PLTE chunk, but none was present.",
		))
		canInflate = false
	}
	if !seenIEND {
		canInflate = false
	}

	res.CanInflate = canInflate && res.Status == scan.StatusComplete
	return res
}

func validateTRNS(
	r io.Reader,
	chunkTypeBytes []byte,
	chunkLen uint32,
	ihdr IHDR,
	seenIDAT, seenPLTE, plteValid bool,
	plteEntries int,
	seenTRNS bool,
	scratch []byte,
) ([]scan.Finding, error) {
	var findings []scan.Finding

	if seenTRNS {
		findings = append(findings, specFinding(
			CodeTRNSDuplicate,
			"Multiple tRNS chunks found; the PNG specification allows at most one tRNS chunk.",
		))
	}
	if seenIDAT {
		findings = append(findings, specFinding(
			CodeTRNSAfterIDAT,
			"tRNS chunk appears after IDAT; the PNG specification requires tRNS before the first IDAT.",
		))
	}

	// Read small fixed sample payloads directly only when length matches type 0 (2B) or type 2 (6B).
	var smallBuf [6]byte
	readSmall := (ihdr.ColorType == 0 && chunkLen == 2) || (ihdr.ColorType == 2 && chunkLen == 6)

	var crcOK bool
	var err error
	if readSmall {
		if _, err = io.ReadFull(r, smallBuf[:chunkLen]); err != nil {
			return findings, err
		}
		var crcBuf [4]byte
		if _, err = io.ReadFull(r, crcBuf[:]); err != nil {
			return findings, err
		}
		crcOK = computeCRC(chunkTypeBytes, smallBuf[:chunkLen]) == binary.BigEndian.Uint32(crcBuf[:])
	} else {
		crcOK, err = verifyChunkCRCStream(r, chunkTypeBytes, int64(chunkLen), scratch)
		if err != nil {
			return findings, err
		}
	}

	if !crcOK {
		findings = append(findings, specFinding(
			CodeChunkCRCMismatch,
			"tRNS chunk failed CRC verification.",
		))
	}

	maxSample := uint16(0xFFFF)
	if ihdr.BitDepth < 16 {
		maxSample = uint16((1 << ihdr.BitDepth) - 1)
	}

	switch ihdr.ColorType {
	case 0:
		if chunkLen != 2 {
			findings = append(findings, specFinding(
				CodeTRNSLengthInvalid,
				fmt.Sprintf("tRNS length for color type 0 is %d bytes; the PNG specification requires exactly 2 bytes.", chunkLen),
			))
		} else {
			gray := binary.BigEndian.Uint16(smallBuf[0:2])
			if gray > maxSample {
				findings = append(findings, specFinding(
					CodeTRNSSampleOutOfRange,
					fmt.Sprintf("tRNS grayscale sample %d exceeds maximum %d for bit depth %d.", gray, maxSample, ihdr.BitDepth),
				))
			}
		}
	case 2:
		if chunkLen != 6 {
			findings = append(findings, specFinding(
				CodeTRNSLengthInvalid,
				fmt.Sprintf("tRNS length for color type 2 is %d bytes; the PNG specification requires exactly 6 bytes.", chunkLen),
			))
		} else {
			rv := binary.BigEndian.Uint16(smallBuf[0:2])
			gv := binary.BigEndian.Uint16(smallBuf[2:4])
			bv := binary.BigEndian.Uint16(smallBuf[4:6])
			if rv > maxSample || gv > maxSample || bv > maxSample {
				findings = append(findings, specFinding(
					CodeTRNSSampleOutOfRange,
					fmt.Sprintf("tRNS RGB sample (%d,%d,%d) exceeds maximum %d for bit depth %d.", rv, gv, bv, maxSample, ihdr.BitDepth),
				))
			}
		}
	case 3:
		if !seenPLTE {
			findings = append(findings, specFinding(
				CodeTRNSBeforePLTE,
				"tRNS chunk appears before PLTE for color type 3; the PNG specification requires tRNS after PLTE.",
			))
		}
		if chunkLen == 0 {
			findings = append(findings, specFinding(
				CodeTRNSLengthInvalid,
				"tRNS chunk for color type 3 has 0 bytes; expected 1..palette_entries bytes.",
			))
		} else if plteValid && int(chunkLen) > plteEntries {
			findings = append(findings, specFinding(
				CodeTRNSLengthInvalid,
				fmt.Sprintf("tRNS length %d exceeds the %d palette entries defined by PLTE.", chunkLen, plteEntries),
			))
		} else if !plteValid && chunkLen > 256 {
			findings = append(findings, specFinding(
				CodeTRNSLengthInvalid,
				fmt.Sprintf("tRNS length %d exceeds the maximum 256 palette entries.", chunkLen),
			))
		}
	case 4, 6:
		findings = append(findings, specFinding(
			CodeTRNSForbidden,
			fmt.Sprintf("tRNS chunk is forbidden for PNG color type %d, which already includes an alpha channel.", ihdr.ColorType),
		))
	}

	return findings, nil
}

func verifyChunkCRCStream(r io.Reader, chunkType []byte, length int64, scratch []byte) (bool, error) {
	h := crc32.NewIEEE()
	_, _ = h.Write(chunkType)

	if length > 0 {
		n, err := io.CopyBuffer(h, io.LimitReader(r, length), scratch)
		if err != nil {
			return false, err
		}
		if n != length {
			return false, io.ErrUnexpectedEOF
		}
	}

	var crcBuf [4]byte
	if _, err := io.ReadFull(r, crcBuf[:]); err != nil {
		return false, err
	}
	return h.Sum32() == binary.BigEndian.Uint32(crcBuf[:]), nil
}

func computeCRC(chunkType, data []byte) uint32 {
	h := crc32.NewIEEE()
	_, _ = h.Write(chunkType)
	_, _ = h.Write(data)
	return h.Sum32()
}

func isValidChunkType(b []byte) bool {
	if len(b) != 4 {
		return false
	}
	for _, c := range b {
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
			return false
		}
	}
	return true
}

func isCriticalChunk(b []byte) bool {
	return len(b) == 4 && (b[0]&0x20) == 0
}

func specFinding(code, detail string) scan.Finding {
	return scan.Finding{
		Kind:        scan.FindingKindIndicator,
		Code:        code,
		Rule:        scan.RuleFormatSpec,
		Explanation: detail + " This is a PNG file-format specification violation, not proof that the file is malicious or merely corrupted.",
	}
}

func policyFinding(code, detail string) scan.Finding {
	return scan.Finding{
		Kind:        scan.FindingKindIndicator,
		Code:        code,
		Rule:        scan.RuleHexHoundPolicy,
		Explanation: detail + " This is a HexHound resource-policy limit, not a PNG specification violation and not proof that the file is malicious.",
	}
}

func incompleteStream(res StreamResult, reason string) StreamResult {
	res.Status = scan.StatusIncomplete
	res.StatusReason = reason
	res.CanInflate = false
	return res
}
