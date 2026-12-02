package zip

const (
	// MaxEOCDSearchWindow is the maximum distance from EOF where a valid
	// End of Central Directory (22-byte header + max 65,535-byte comment) can begin.
	MaxEOCDSearchWindow int64 = 22 + 65535

	// MaxCentralDirSize caps the total Central Directory byte size HexHound will parse (64 MiB).
	MaxCentralDirSize uint64 = 64 * 1024 * 1024

	// MaxEntryCount caps how many Central Directory entries HexHound will inspect per archive.
	MaxEntryCount uint64 = 10_000

	// MaxTotalUncompressedSize flags archives whose combined declared uncompressed
	// size exceeds 1 GiB (static zip-bomb threshold without extracting bytes).
	MaxTotalUncompressedSize uint64 = 1 * 1024 * 1024 * 1024

	// MinBytesForRatioCheck avoids false positives on small, highly compressible
	// XML files inside legitimate .docx/.xlsx/.pptx containers (1 MiB).
	MinBytesForRatioCheck uint64 = 1 * 1024 * 1024

	// MaxCompressionRatio flags individual entries (>= MinBytesForRatioCheck) whose
	// uncompressed-to-compressed ratio exceeds 100:1.
	MaxCompressionRatio float64 = 100.0
)
