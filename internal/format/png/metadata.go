package png

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

const (
	CodeMetadataURL                = "png.metadata_url"
	CodeMetadataMalformed          = "png.metadata_malformed"
	CodePolicyMetadataChunkSize    = "png.policy_metadata_chunk_size"
	CodePolicyMetadataDecompressed = "png.policy_metadata_decompressed_size"
)

var urlPattern = regexp.MustCompile(`(?i)\b(?:https?|ftp|file|ws|wss)://[^\s<>"'\x00-\x1f\x7f]+`)

type metadataOutcome struct {
	findings         []scan.Finding
	incomplete       bool
	incompleteReason string
}

// inspectMetadataChunk validates the CRC and wire format of tEXt, zTXt, iTXt, or eXIf
// chunks within HexHound's memory/decompression caps and emits Indicators for any URLs found.
func inspectMetadataChunk(r io.Reader, chunkTypeBytes []byte, chunkLen uint32, scratch []byte) (metadataOutcome, error) {
	var out metadataOutcome
	chunkType := string(chunkTypeBytes)

	// 1. Enforce raw chunk size cap BEFORE allocating memory.
	if chunkLen > MaxMetadataChunkSize {
		crcOK, err := verifyChunkCRCStream(r, chunkTypeBytes, int64(chunkLen), scratch)
		if err != nil {
			return out, err
		}
		if !crcOK {
			out.findings = append(out.findings, specFinding(
				CodeChunkCRCMismatch,
				fmt.Sprintf("%s chunk failed CRC verification.", chunkType),
			))
		}
		out.findings = append(out.findings, policyFinding(
			CodePolicyMetadataChunkSize,
			fmt.Sprintf("%s chunk length %d exceeds HexHound's %d-byte metadata inspection limit.", chunkType, chunkLen, MaxMetadataChunkSize),
		))
		out.incomplete = true
		out.incompleteReason = fmt.Sprintf("%s chunk length %d exceeded %d-byte metadata policy cap", chunkType, chunkLen, MaxMetadataChunkSize)
		return out, nil
	}

	// 2. Read bounded payload and 4-byte CRC.
	data := make([]byte, chunkLen)
	if _, err := io.ReadFull(r, data); err != nil {
		return out, err
	}
	var crcBuf [4]byte
	if _, err := io.ReadFull(r, crcBuf[:]); err != nil {
		return out, err
	}

	crcOK := computeCRC(chunkTypeBytes, data) == binary.BigEndian.Uint32(crcBuf[:])
	if !crcOK {
		out.findings = append(out.findings, specFinding(
			CodeChunkCRCMismatch,
			fmt.Sprintf("%s chunk failed CRC verification.", chunkType),
		))
	}

	// 3. Parse chunk-specific wire structure and collect text to scan for URLs.
	var keyword string
	var textPayload []byte

	switch chunkType {
	case "tEXt":
		kw, text, ok := parseTEXT(data)
		keyword = kw
		textPayload = text
		if !ok {
			out.findings = append(out.findings, specFinding(
				CodeMetadataMalformed,
				"tEXt chunk has a missing or invalid keyword separator (PNG requires a 1..79 byte keyword followed by a null byte).",
			))
		}

	case "zTXt":
		kw, compMethod, compData, ok := parseZTXT(data)
		keyword = kw
		if !ok {
			out.findings = append(out.findings, specFinding(
				CodeMetadataMalformed,
				"zTXt chunk is truncated or has an invalid keyword separator.",
			))
			return out, nil
		}
		if compMethod != 0 {
			out.findings = append(out.findings, specFinding(
				CodeMetadataMalformed,
				fmt.Sprintf("zTXt chunk uses compression method %d; the PNG specification allows only 0 (zlib).", compMethod),
			))
			return out, nil
		}
		if !crcOK {
			// Fail closed: do not decompress zlib bytes from a chunk that failed CRC.
			return out, nil
		}
		inflated, policyTrip, err := inflateMetadata(compData)
		if policyTrip {
			out.findings = append(out.findings, policyFinding(
				CodePolicyMetadataDecompressed,
				fmt.Sprintf("Decompressed zTXt metadata exceeded HexHound's %d-byte limit.", MaxMetadataDecompressedSize),
			))
			out.incomplete = true
			out.incompleteReason = fmt.Sprintf("zTXt decompressed size exceeded %d-byte policy cap", MaxMetadataDecompressedSize)
			return out, nil
		}
		if err != nil {
			out.findings = append(out.findings, specFinding(
				CodeMetadataMalformed,
				fmt.Sprintf("zTXt zlib decompression failed: %v.", err),
			))
			return out, nil
		}
		textPayload = inflated

	case "iTXt":
		kw, compFlag, compMethod, rawText, ok := parseITXT(data)
		keyword = kw
		if !ok {
			out.findings = append(out.findings, specFinding(
				CodeMetadataMalformed,
				"iTXt chunk has invalid null-terminated header fields.",
			))
			return out, nil
		}
		switch compFlag {
		case 0:
			textPayload = rawText
		case 1:
			if compMethod != 0 {
				out.findings = append(out.findings, specFinding(
					CodeMetadataMalformed,
					fmt.Sprintf("iTXt chunk uses compression method %d; the PNG specification allows only 0 (zlib).", compMethod),
				))
				return out, nil
			}
			if !crcOK {
				return out, nil
			}
			inflated, policyTrip, err := inflateMetadata(rawText)
			if policyTrip {
				out.findings = append(out.findings, policyFinding(
					CodePolicyMetadataDecompressed,
					fmt.Sprintf("Decompressed iTXt metadata exceeded HexHound's %d-byte limit.", MaxMetadataDecompressedSize),
				))
				out.incomplete = true
				out.incompleteReason = fmt.Sprintf("iTXt decompressed size exceeded %d-byte policy cap", MaxMetadataDecompressedSize)
				return out, nil
			}
			if err != nil {
				out.findings = append(out.findings, specFinding(
					CodeMetadataMalformed,
					fmt.Sprintf("iTXt zlib decompression failed: %v.", err),
				))
				return out, nil
			}
			textPayload = inflated
		default:
			out.findings = append(out.findings, specFinding(
				CodeMetadataMalformed,
				fmt.Sprintf("iTXt compression flag is %d; the PNG specification allows only 0 or 1.", compFlag),
			))
			return out, nil
		}

	case "eXIf":
		if !hasValidTIFFHeader(data) {
			out.findings = append(out.findings, specFinding(
				CodeMetadataMalformed,
				"eXIf chunk does not begin with a valid TIFF endianness header (II*\\x00 or MM\\x00*).",
			))
		}
		textPayload = data
	}

	// 4. Extract deduplicated URLs from the decoded metadata payload.
	for _, u := range extractURLs(textPayload) {
		out.findings = append(out.findings, metadataURLFinding(chunkType, keyword, u))
	}

	return out, nil
}

// parseTEXT decodes: keyword (1..79B) + 0x00 + text.
func parseTEXT(data []byte) (keyword string, text []byte, ok bool) {
	idx := bytes.IndexByte(data, 0)
	if idx < 1 || idx > 79 {
		return "", data, false
	}
	return string(data[:idx]), data[idx+1:], true
}

// parseZTXT decodes: keyword (1..79B) + 0x00 + compressionMethod (1B) + compressedText.
func parseZTXT(data []byte) (keyword string, compMethod byte, compData []byte, ok bool) {
	idx := bytes.IndexByte(data, 0)
	if idx < 1 || idx > 79 || len(data) < idx+2 {
		return "", 0, nil, false
	}
	return string(data[:idx]), data[idx+1], data[idx+2:], true
}

// parseITXT decodes:
// keyword (1..79B) + 0x00 + compFlag (1B) + compMethod (1B) + langTag + 0x00 + transKeyword + 0x00 + text.
func parseITXT(data []byte) (keyword string, compFlag, compMethod byte, text []byte, ok bool) {
	idx1 := bytes.IndexByte(data, 0)
	if idx1 < 1 || idx1 > 79 || len(data) < idx1+5 {
		return "", 0, 0, nil, false
	}
	keyword = string(data[:idx1])
	compFlag = data[idx1+1]
	compMethod = data[idx1+2]

	rest := data[idx1+3:]
	idx2 := bytes.IndexByte(rest, 0)
	if idx2 < 0 || len(rest) < idx2+2 {
		return keyword, compFlag, compMethod, nil, false
	}
	rest = rest[idx2+1:]

	idx3 := bytes.IndexByte(rest, 0)
	if idx3 < 0 {
		return keyword, compFlag, compMethod, nil, false
	}
	return keyword, compFlag, compMethod, rest[idx3+1:], true
}

func hasValidTIFFHeader(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	return (data[0] == 'I' && data[1] == 'I' && data[2] == 0x2A && data[3] == 0x00) ||
		(data[0] == 'M' && data[1] == 'M' && data[2] == 0x00 && data[3] == 0x2A)
}

func inflateMetadata(compressed []byte) ([]byte, bool, error) {
	zr, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, false, err
	}
	defer zr.Close()

	lr := &policyLimitReader{
		r:     zr,
		limit: MaxMetadataDecompressedSize,
	}
	inflated, err := io.ReadAll(lr)
	if errors.Is(err, errPolicyDecompressedLimit) || lr.read > lr.limit {
		return nil, true, errPolicyDecompressedLimit
	}
	if err != nil {
		return nil, false, err
	}
	return inflated, false, nil
}

func extractURLs(payload []byte) []string {
	matches := urlPattern.FindAll(payload, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(matches))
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

func metadataURLFinding(chunkType, keyword, rawURL string) scan.Finding {
	location := fmt.Sprintf("PNG %s metadata chunk", chunkType)
	if keyword != "" {
		location = fmt.Sprintf("PNG %s metadata chunk (keyword %q)", chunkType, keyword)
	}
	return scan.Finding{
		Kind: scan.FindingKindIndicator,
		Code: CodeMetadataURL,
		Rule: scan.RuleHexHoundPolicy,
		Explanation: fmt.Sprintf(
			"Embedded URL %q found in %s. This is a HexHound content-inspection Indicator: embedded URLs in image metadata may belong to legitimate camera/editor schemas or external tracking/payload hosts, and do not by themselves prove malicious intent.",
			rawURL, location,
		),
	}
}
