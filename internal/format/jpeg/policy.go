package jpeg

const (
	// MaxPixelCount caps declared SOF width*height at 100 megapixels to flag
	// JPEG pixel-bomb headers (e.g., 65535x65535 -> ~12.8 GiB RGB allocation).
	MaxPixelCount uint64 = 100_000_000

	// MaxSegmentCount caps total JPEG marker segments inspected per file
	// to prevent marker-flood CPU exhaustion.
	MaxSegmentCount int = 10_000

	// MaxScanCount caps the number of SOS (Start of Scan) headers per file;
	// legitimate progressive JPEGs typically contain ~10 scans.
	MaxScanCount int = 64

	// MaxMetadataTotalBytes caps cumulative COM/APP0..APP15 payload bytes
	// inspected for URLs and metadata structure across a single file (4 MiB).
	MaxMetadataTotalBytes int64 = 4 * 1024 * 1024

	// MaxEntropyScanBytes caps total entropy-coded scan bytes streamed per file (64 MiB).
	MaxEntropyScanBytes int64 = 64 * 1024 * 1024

	// scanBufSize is the fixed scratch buffer size used when streaming entropy data
	// or skipping non-metadata segments.
	scanBufSize = 32 * 1024
)
