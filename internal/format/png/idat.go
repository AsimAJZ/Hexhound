package png

import (
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/AsimAJZ/hexhound/internal/scan"
)

const (
	CodeIDATZlibInvalid        = "png.idat_zlib_invalid"
	CodeIDATDataTruncated      = "png.idat_data_truncated"
	CodeIDATDataTrailing       = "png.idat_data_trailing"
	CodeIDATInvalidFilterByte  = "png.idat_invalid_filter_byte"
	CodePolicyDecompressedSize = "png.policy_decompressed_size"
	CodePolicyScanlineSize     = "png.policy_scanline_size"
)

var errPolicyDecompressedLimit = errors.New("decompressed IDAT size exceeded HexHound policy limit")

// Result is the complete output of the PNG format analyzer for one scanned file.
type Result struct {
	Findings     []scan.Finding
	Status       scan.AnalysisStatus
	StatusReason string
}

// AnalyzeFile opens path and runs the full PNG analyzer (chunk stream + IDAT).
func AnalyzeFile(path string) Result {
	file, err := os.Open(path)
	if err != nil {
		return Result{
			Status:       scan.StatusIncomplete,
			StatusReason: fmt.Sprintf("opening PNG file: %v", err),
		}
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return Result{
			Status:       scan.StatusIncomplete,
			StatusReason: fmt.Sprintf("stat PNG file: %v", err),
		}
	}

	return Analyze(file, info.Size())
}

// Analyze runs PNG chunk-stream validation and, if prerequisites pass,
// streams IDAT decompression and row-by-row unfiltering.
func Analyze(ra io.ReaderAt, fileSize int64) Result {
	sr := io.NewSectionReader(ra, 0, fileSize)
	stream := InspectStream(sr, fileSize)

	res := Result{
		Findings:     stream.Findings,
		Status:       stream.Status,
		StatusReason: stream.StatusReason,
	}
	if !stream.CanInflate {
		return res
	}

	idatRes := InspectIDAT(ra, stream)
	res.Findings = append(res.Findings, idatRes.Findings...)
	if idatRes.Status == scan.StatusIncomplete {
		res.Status = scan.StatusIncomplete
		res.StatusReason = idatRes.StatusReason
	}
	return res
}

// InspectIDAT stream-decompresses the concatenated IDAT spans from ra,
// validates scanline sizes and filter bytes for interlace 0 or Adam7 (1),
// reverses filters row-by-row using bounded buffers, and discards pixel data.
func InspectIDAT(ra io.ReaderAt, stream StreamResult) Result {
	res := Result{Status: scan.StatusComplete}
	if !stream.CanInflate || !stream.HasValidIHDR || len(stream.IDATSpans) == 0 {
		return res
	}

	passes, bpp, maxScanline := buildPassLayouts(stream.IHDR)
	if maxScanline > uint64(MaxScanlineSize) {
		res.Findings = append(res.Findings, policyFinding(
			CodePolicyScanlineSize,
			fmt.Sprintf("Required PNG scanline buffer (%d bytes) exceeds HexHound's %d-byte scanline limit.", maxScanline, MaxScanlineSize),
		))
		res.Status = scan.StatusIncomplete
		res.StatusReason = fmt.Sprintf("scanline size %d exceeded %d-byte policy cap", maxScanline, MaxScanlineSize)
		return res
	}

	// Build a streaming concatenated reader over the recorded IDAT spans.
	ioErr := &ioErrorTracker{}
	readers := make([]io.Reader, 0, len(stream.IDATSpans))
	for _, span := range stream.IDATSpans {
		sr := io.NewSectionReader(ra, span.Offset, int64(span.Length))
		readers = append(readers, &trackedReader{r: sr, tracker: ioErr})
	}
	compressed := io.MultiReader(readers...)

	zr, err := zlib.NewReader(compressed)
	if err != nil {
		if ioErr.err != nil {
			return incompleteResult(res, fmt.Sprintf("reading IDAT stream: %v", ioErr.err))
		}
		res.Findings = append(res.Findings, specFinding(
			CodeIDATZlibInvalid,
			fmt.Sprintf("IDAT data failed zlib initialization: %v.", err),
		))
		return res
	}
	defer zr.Close()

	lr := &policyLimitReader{
		r:     zr,
		limit: MaxDecompressedIDATSize,
	}

	maxRowBytes := int(maxScanline - 1)
	if maxRowBytes < 0 {
		maxRowBytes = 0
	}
	currRow := make([]byte, maxRowBytes)
	prevRow := make([]byte, maxRowBytes)
	var filterByte [1]byte

	for _, pass := range passes {
		if pass.Empty() {
			continue
		}

		rowLen := int(pass.RowBytes)
		clear(prevRow[:rowLen])

		for row := uint64(0); row < pass.Height; row++ {
			_, err := io.ReadFull(lr, filterByte[:])
			if err != nil || lr.read > lr.limit {
				return handleInflateReadError(res, err, lr, ioErr)
			}

			curr := currRow[:rowLen]
			_, err = io.ReadFull(lr, curr)
			if err != nil || lr.read > lr.limit {
				return handleInflateReadError(res, err, lr, ioErr)
			}

			if !unfilterRow(filterByte[0], curr, prevRow[:rowLen], bpp) {
				res.Findings = append(res.Findings, specFinding(
					CodeIDATInvalidFilterByte,
					fmt.Sprintf("Invalid PNG scanline filter byte %d at pass %d, row %d (specification allows 0..4).", filterByte[0], pass.PassIndex, row),
				))
				return res
			}

			// Swap buffers so reconstructed pixels serve only as the next row's
			// filter reference and are never retained as a bitmap.
			currRow, prevRow = prevRow, currRow
		}
	}

	// Probe one byte past the expected image data so zlib verifies the Adler-32
	// trailer and we detect unexpected trailing decompressed bytes.
	var extra [1]byte
	n, err := lr.Read(extra[:])
	if errors.Is(err, errPolicyDecompressedLimit) || lr.read > lr.limit {
		return decompressedCapResult(res)
	}
	if ioErr.err != nil {
		return incompleteResult(res, fmt.Sprintf("reading IDAT stream trailer: %v", ioErr.err))
	}
	if n > 0 {
		res.Findings = append(res.Findings, specFinding(
			CodeIDATDataTrailing,
			"Decompressed IDAT stream contains unexpected extra bytes past the expected image scanlines.",
		))
		return res
	}
	if err != nil && !errors.Is(err, io.EOF) {
		res.Findings = append(res.Findings, specFinding(
			CodeIDATZlibInvalid,
			fmt.Sprintf("IDAT zlib stream failed final verification: %v.", err),
		))
		return res
	}

	return res
}

func handleInflateReadError(res Result, err error, lr *policyLimitReader, ioErr *ioErrorTracker) Result {
	if errors.Is(err, errPolicyDecompressedLimit) || lr.read > lr.limit {
		return decompressedCapResult(res)
	}
	if ioErr.err != nil {
		return incompleteResult(res, fmt.Sprintf("reading IDAT bytes from file: %v", ioErr.err))
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		res.Findings = append(res.Findings, specFinding(
			CodeIDATDataTruncated,
			"Decompressed IDAT image data ended before all expected scanlines were read.",
		))
		return res
	}
	res.Findings = append(res.Findings, specFinding(
		CodeIDATZlibInvalid,
		fmt.Sprintf("IDAT zlib decompression failed: %v.", err),
	))
	return res
}

func decompressedCapResult(res Result) Result {
	res.Findings = append(res.Findings, policyFinding(
		CodePolicyDecompressedSize,
		fmt.Sprintf("Decompressed IDAT size exceeded HexHound's %d-byte limit.", MaxDecompressedIDATSize),
	))
	res.Status = scan.StatusIncomplete
	res.StatusReason = fmt.Sprintf("decompressed IDAT size exceeded %d-byte policy cap", MaxDecompressedIDATSize)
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

type policyLimitReader struct {
	r     io.Reader
	read  int64
	limit int64
}

func (l *policyLimitReader) Read(p []byte) (int, error) {
	if l.read > l.limit {
		return 0, errPolicyDecompressedLimit
	}
	remaining := l.limit - l.read + 1
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	if l.read > l.limit {
		return n, errPolicyDecompressedLimit
	}
	return n, err
}
